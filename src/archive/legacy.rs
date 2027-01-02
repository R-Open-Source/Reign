// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Import only the portable export emitted by scripts/migrate-sqlite.py.
//! No SQLite driver is linked into the server, database SDK or product code.
use super::{Config, Db, Objects, Record, Stage, regular, resources, store, validate};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    format: String,
    issuer: String,
    version: i32,
}
fn lines(path: &Path) -> Result<impl Iterator<Item = std::io::Result<String>>> {
    Ok(BufReader::new(fs::File::open(path)?).lines())
}
/// Bound batches both by number of rows and encoded bytes. A single
/// pre-existing large row may exceed the target and is sent on its own.
fn batches(path: &Path) -> Result<impl Iterator<Item = std::io::Result<Vec<String>>>> {
    let mut lines = lines(path)?;
    Ok(std::iter::from_fn(move || {
        let mut rows = Vec::new();
        let mut size = 0;
        while rows.len() < 512 && size < 1024 * 1024 {
            let Some(next) = lines.next() else { break };
            let row = match next {
                Ok(row) => row,
                Err(e) => return Some(Err(e)),
            };
            size += row.len();
            rows.push(row);
        }
        (!rows.is_empty()).then_some(Ok(rows))
    }))
}
/// All table names are fixed here. The source schema and product identifiers
/// are data, and must never be interpreted as SQL by Reign.
async fn copy(stage: &Stage, folder: &Path, table: &str) -> Result<()> {
    let path = folder.join(format!("{table}.ndjson"));
    if !path.try_exists()? {
        return Ok(());
    }
    let mut tx = stage.db.pool.begin().await?;
    let sql = format!(
        "INSERT INTO public.{table} SELECT * FROM jsonb_populate_recordset(NULL::public.{table},$1::jsonb)"
    );
    for batch in batches(&path)? {
        let rows = batch?;
        let inserted = sqlx::query(&sql)
            .bind(format!("[{}]", rows.join(",")))
            .execute(&mut *tx)
            .await
            .with_context(|| format!("旧表 {table} 的数据不兼容"))?;
        ensure!(
            inserted.rows_affected() == rows.len() as u64,
            "旧表 {table} 行数不一致"
        );
    }
    if matches!(table, "service_events" | "audit_events" | "logs") {
        sqlx::query(&format!("SELECT setval(pg_get_serial_sequence('public.{table}','id'),coalesce(max(id),1),count(*)>0) FROM public.{table}"))
            .execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}
async fn product(stage: &Stage, objects: &Objects, folder: &Path, mut r: Record) -> Result<()> {
    let id = r.active.id().to_owned();
    ensure!(
        reign_package::valid_id(&id)
            && store::safe_data_id(&r.data_id)
            && matches!(r.active.manifest.manifest_version, 1 | 2),
        "旧组件记录无效"
    );
    r.installed = false;
    r.enabled = false;
    r.previous = None;
    r.generation = r.generation.checked_add(1).context("旧组件代次溢出")?;
    if !r.settings.is_empty() {
        resources::Key::existing(&stage.root)?.resolve(&r.active.manifest, &r.settings)?;
    }
    let data = store::data_path(&stage.root, &r)?;
    store::directory_parent(&data)?;
    resources::directory(&data, true)?;
    let source = folder.join("products").join(&id);
    let sql = source.join("rows.ndjson");
    if sql.try_exists()? {
        let mut tx = stage.db.pool.begin().await?;
        for batch in batches(&sql)? {
            let rows = batch?;
            let mut insert = sqlx::QueryBuilder::<sqlx::Postgres>::new(
                "INSERT INTO legacy_rows(service_id,relation,ordinal,data) ",
            );
            let mut parsed = Vec::with_capacity(rows.len());
            for item in rows {
                let (relation, n, row): (String, i64, serde_json::Value) =
                    serde_json::from_str(&item)?;
                ensure!(n > 0 && row.is_object(), "旧组件行格式无效");
                parsed.push((relation, n, row.to_string()));
            }
            let expected = parsed.len();
            insert.push_values(parsed, |mut query, (relation, n, data)| {
                query
                    .push_bind(&id)
                    .push_bind(relation)
                    .push_bind(n)
                    .push_bind(data);
            });
            let result = insert.build().persistent(false).execute(&mut *tx).await?;
            ensure!(
                result.rows_affected() == expected as u64,
                "旧组件行数不一致"
            );
        }
        tx.commit().await?;
    }
    let path = source.join("files");
    if path.try_exists()? {
        let binding = crate::objects::Binding::new(&r).context("未声明的旧文件存储")?;
        for group in fs::read_dir(path)? {
            let group = group?;
            let space = group
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("无效文件空间"))?;
            for file in fs::read_dir(group.path())? {
                let file = file?;
                let key = file
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("无效对象键"))?;
                let req = reign_service::ObjectRequest::Put {
                    space: space.clone(),
                    key: key.clone(),
                };
                ensure!(
                    req.valid() && file.file_type()?.is_file(),
                    "旧文件路径不兼容"
                );
                objects
                    .store_file(&binding, &space, &key, fs::File::open(file.path())?)
                    .await?;
            }
        }
    }
    sqlx::query("INSERT INTO installed VALUES($1,$2)")
        .bind(&id)
        .bind(serde_json::to_string(&r)?)
        .execute(&stage.db.pool)
        .await?;
    Ok(())
}
pub async fn import(cfg: &Config, db: &Db, input: &Path) -> Result<()> {
    let digest = validate(input)?;
    let folder = input.join("payload");
    let meta: Export = serde_json::from_slice(&regular(&folder.join("legacy.json"), 8192)?)?;
    ensure!(
        meta.format == "reign-offline-v1"
            && (1..=3).contains(&meta.version)
            && meta.issuer == cfg.issuer,
        "导出版本或原 issuer 不匹配"
    );
    let stage = Stage::new(cfg, db).await?;
    let result = async {
        let mut tx = stage.db.pool.begin().await?;
        Db::initialize(&mut tx, &stage.volume, &stage.storage).await?;
        tx.commit().await?;
        for table in [
            "users",
            "module_data",
            "server_identity",
            "service_events",
            "audit_events",
            "log_policies",
            "logs",
        ] {
            copy(&stage, &folder, table).await?;
        }
        let active: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT FROM users WHERE admin AND active)")
                .fetch_one(&stage.db.pool)
                .await?;
        ensure!(active, "旧账号库没有可用的管理员");
        let issuer: Option<String> =
            sqlx::query_scalar("SELECT issuer FROM server_identity WHERE id=1")
                .fetch_optional(&stage.db.pool)
                .await?;
        ensure!(
            issuer.is_none_or(|s| s == cfg.issuer),
            "账号库已绑定其他来源"
        );
        let key = folder.join("settings.key");
        if key.try_exists()? {
            store::write_file(&stage.root.join("settings.key"), &regular(&key, 32)?, 0o600)?;
        }
        resources::Key::load(&stage.root)?;
        let objects = Objects::load(&stage.db, &stage.storage, &stage.root).await?;
        for item in lines(&folder.join("installed.ndjson"))? {
            product(&stage, &objects, &folder, serde_json::from_str(&item?)?).await?;
        }
        crate::audit::record(
            &mut *stage.db.pool.acquire().await?,
            "cli",
            "reign",
            "volume.migrate",
            "success",
            &digest,
        )
        .await?;
        ensure!(validate(input)? == digest, "导入时源数据发生变化");
        stage.publish(cfg, db).await
    }
    .await;
    stage.finish(db, result).await?;
    println!("离线迁移已完成。旧凭据已注销，服务数据待签名 v3 组件导入。");
    Ok(())
}
