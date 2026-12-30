// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Local service recovery points live outside the active generation. A manual
//! backup owns its bytes. Migration snapshots share immutable file objects.
use super::{
    Record,
    resources::{self, Settings},
    store,
};
use crate::{
    Shared,
    auth::{Session, secret},
    db::Db,
    error::{Error, Result},
};
use anyhow::{Context, ensure};
use sqlx::Row;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct Backup {
    pub id: String,
    pub service: String,
    pub at: String,
    pub release: String,
    pub reason: String,
    pub size: i64,
    pub digest: String,
    publisher: String,
    product: String,
    manifest_version: u16,
    pub data_version: u32,
    pub schema: Option<u32>,
    files: bool,
    pub settings: Settings,
}
impl Backup {
    pub fn source(&self) -> reign_service::PreviousData {
        reign_service::PreviousData {
            manifest_version: self.manifest_version,
            data_version: self.data_version,
            schema_version: self.schema,
            restoring: true,
        }
    }
    pub fn needs_migration(&self, r: &Record) -> bool {
        let m = &r.active.manifest;
        self.manifest_version != m.manifest_version
            || self.data_version != m.data_version
            || self.schema != m.schema()
            || self.files != m.file_policy().files
    }
    pub fn compatible(&self, r: &Record) -> bool {
        let m = &r.active.manifest;
        r.installed
            && self.reason != "damaged"
            && self.service == m.service_id
            && self.publisher == r.active.publisher
            && self.product == m.app_id
            && self.manifest_version == 3
            && m.manifest_version == 3
            && (self.data_version == m.data_version || m.migrate_from.contains(&self.data_version))
            && self.schema <= m.schema()
            && (!self.files || m.file_policy().files)
    }
}
fn location(root: &Path, service: &str, id: &str) -> anyhow::Result<PathBuf> {
    ensure!(
        reign_package::valid_id(service) && store::safe_data_id(id),
        "无效备份"
    );
    let base = root.join("backups");
    resources::directory(&base, false)?;
    let parent = base.join(service);
    resources::directory(&parent, true)?;
    Ok(parent.join(id))
}

pub async fn list(db: &Db, service: &str) -> Result<Vec<Backup>> {
    let rows=sqlx::query("SELECT id,service_id,to_char(to_timestamp(created) AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),
        release,reason,size,digest,publisher,app_id,manifest_version,data_version,schema_version,has_files,settings
        FROM service_backups WHERE service_id=$1 ORDER BY seq DESC LIMIT 100")
        .bind(service).fetch_all(&db.pool).await?;
    let mut out = Vec::new();
    for r in rows {
        out.push(Backup {
            id: r.try_get(0)?,
            service: r.try_get(1)?,
            at: r.try_get(2)?,
            release: r.try_get(3)?,
            reason: r.try_get(4)?,
            size: r.try_get(5)?,
            digest: r.try_get(6)?,
            publisher: r.try_get(7)?,
            product: r.try_get(8)?,
            manifest_version: r.try_get::<i64, _>(9)?.try_into().context("无效清单版本")?,
            data_version: r
                .try_get::<i64, _>(10)?
                .try_into()
                .context("无效数据版本")?,
            schema: r
                .try_get::<Option<i64>, _>(11)?
                .map(u32::try_from)
                .transpose()
                .context("无效结构版本")?,
            files: r.try_get(12)?,
            settings: serde_json::from_str(r.try_get::<&str, _>(13)?).context("备份配置无效")?,
        });
    }
    Ok(out)
}
pub async fn create(app: &Shared, r: &Record, actor: &Session, reason: &'static str) -> Result<()> {
    let id = secret();
    let service = r.active.id();
    let dest = location(&app.managed.root, service, &id)?;
    ensure_fresh(&dest)?;
    let mut tx = app.db.pool.begin().await?;
    actor.check(&mut tx).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM service_backups WHERE service_id=$1")
        .bind(service)
        .fetch_one(&mut *tx)
        .await?;
    if count >= 100 {
        return Err(Error::bad("备份已达上限，请先清理旧备份。"));
    }
    sqlx::query("INSERT INTO retired_backups VALUES($1,$2)")
        .bind(service)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    resources::directory(&dest, true)?;
    let m = &r.active.manifest;
    let mut status = reason;
    let mut db_size = 0i64;
    if let Some(version) = m.schema() {
        let addr = crate::postgres::database_url(&app.db, &app.managed.key, r).await?;
        // Never drop the old generation if its storage cannot be preserved.
        if let Err(e) = crate::postgres::verify(&addr, version).await {
            if reason != "before-restore" {
                return Err(e.into());
            }
            status = "damaged";
        }
        let file = dest.join("service.pgdump");
        crate::postgres::dump(&addr, &file, false).await?;
        db_size = crate::postgres::size(&app.db, r)
            .await?
            .try_into()
            .context("数据库超限")?;
    }
    let logical = app
        .objects
        .snapshot(r, &id, &dest, reason == "manual")
        .await?;
    let size = db_size
        .checked_add(i64::try_from(logical).context("备份过大")?)
        .context("备份过大")?;
    let (digest, _) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        fs::File::open(&dest)?.sync_all()?;
        fs::File::open(dest.parent().unwrap())?.sync_all()?;
        store::tree_digest(&dest)
    })
    .await??;
    let mut tx = app.db.pool.begin().await?;
    actor.check(&mut tx).await?;
    sqlx::query("DELETE FROM retired_backups WHERE service_id=$1 AND id=$2")
        .bind(service)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO service_backups(id,service_id,reason,release,publisher,app_id,manifest_version,data_version,
            schema_version,has_files,settings,size,digest) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)")
        .bind(&id).bind(service).bind(status).bind(m.release.to_string()).bind(&r.active.publisher)
        .bind(&m.app_id).bind(i64::from(m.manifest_version)).bind(i64::from(m.data_version)).bind(m.schema().map(i64::from))
        .bind(m.file_policy().files).bind(serde_json::to_string(&r.settings).context("备份配置无效")?)
        .bind(size).bind(digest).execute(&mut *tx).await?;
    crate::audit::record(
        &mut tx,
        &actor.user.username,
        service,
        "backup.create",
        "success",
        &id,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
fn ensure_fresh(path: &Path) -> anyhow::Result<()> {
    ensure!(!path.try_exists()? && !path.is_symlink(), "恢复点目录冲突");
    Ok(())
}
pub async fn restore(app: &Shared, b: &Backup, r: &Record) -> anyhow::Result<()> {
    ensure!(b.compatible(r), "备份与服务不兼容");
    let source = location(&app.managed.root, &b.service, &b.id)?;
    let folder = source.clone();
    let (digest, _) = tokio::task::spawn_blocking(move || store::tree_digest(&folder)).await??;
    ensure!(digest == b.digest, "恢复点损坏，原数据不变");
    let dump = b.schema.map(|_| source.join("service.pgdump"));
    crate::postgres::stage(app, None, r, dump.as_deref()).await?;
    if b.files {
        app.objects
            .restore_snapshot(r, &source, &b.id, b.reason == "manual")
            .await?;
    }
    if !b.needs_migration(r)
        && let Some(v) = b.schema
    {
        let addr = crate::postgres::database_url(&app.db, &app.managed.key, r).await?;
        crate::postgres::verify(&addr, v).await?;
    }
    Ok(())
}
pub async fn delete(app: &Shared, session: Session, service: String, id: String) -> Result<()> {
    let _serial = app
        .reload_slot
        .try_acquire()
        .map_err(|_| Error::bad("有服务正在变更"))?;
    if app
        .managed
        .views()
        .get(&service)
        .is_none_or(|s| s.task.is_some())
    {
        return Err(Error::bad("服务正在变更"));
    }
    location(&app.managed.root, &service, &id)?;
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    let deleted = sqlx::query("DELETE FROM service_backups WHERE service_id=$1 AND id=$2")
        .bind(&service)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() != 1 {
        return Err(Error::bad("找不到指定备份。"));
    }
    sqlx::query("INSERT INTO retired_backups VALUES($1,$2)")
        .bind(&service)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    crate::audit::record(
        &mut tx,
        &session.user.username,
        &service,
        "backup.delete",
        "success",
        &id,
    )
    .await?;
    tx.commit().await?;
    reap(&app.db, &app.managed.root).await
}
pub async fn reap(db: &Db, root: &Path) -> Result<()> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT service_id,id FROM retired_backups r
        WHERE NOT EXISTS(SELECT FROM service_backups b WHERE b.id=r.id)",
    )
    .fetch_all(&db.pool)
    .await?;
    for (service, id) in rows {
        let path = location(root, &service, &id)?;
        tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
            if path.try_exists()? {
                resources::directory(&path, false)?;
                fs::remove_dir_all(path)?;
            }
            Ok(())
        })
        .await??;
        let mut tx = db.pool.begin().await?;
        sqlx::query("DELETE FROM service_files WHERE service_id=$1 AND data_id=$2")
            .bind(&service)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM retired_backups WHERE service_id=$1 AND id=$2")
            .bind(service)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}
