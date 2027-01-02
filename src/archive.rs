// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Offline disaster recovery. No user-selected path is extracted from a manifest.
//! A checksum detects accidental corruption, not replacement of a trusted backup.
use crate::{
    audit,
    config::Config,
    db::Db,
    manager::{Record, resources, store},
};
use anyhow::{Context, Result, ensure};
pub mod legacy;
use crate::{auth::secret, objects::Objects, postgres};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    path::{Path, PathBuf},
};

fn parent(p: &Path) -> &Path {
    p.parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}
fn directory(path: &Path) -> Result<()> {
    let mut opts = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut opts, 0o700);
    opts.recursive(true).create(path)?;
    resources::directory(path, false)
}
fn open_lock(dir: &Path, name: &str) -> Result<File> {
    let path = dir.join(name);
    ensure!(
        !path.is_symlink() && (!path.try_exists()? || path.is_file()),
        "数据卷锁文件无效"
    );
    let mut opts = File::options();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    Ok(opts.open(path)?)
}

/// All mutating commands share the volume lock. Only one supervisor may run.
/// Maintenance takes it exclusively before connecting to PostgreSQL.
pub fn lock(cfg: &Config, offline: bool, serve: bool) -> Result<Vec<File>> {
    let dir = &cfg.state_dir;
    directory(dir)?;
    let volume = open_lock(dir, ".reign.lock")?;
    if offline {
        volume.try_lock()
    } else {
        volume.try_lock_shared()
    }
    .context("数据卷正在使用，请先停止 Reign 和其他维护命令")?;
    let mut locks = vec![volume];
    if serve {
        let server = open_lock(dir, ".reign-serve.lock")?;
        server
            .try_lock()
            .context("该数据卷已由另一个 Reign 实例管理")?;
        locks.push(server);
    }
    Ok(locks)
}

pub async fn fresh(cfg: &Config, db: &Db) -> Result<()> {
    ensure!(
        db.empty().await?,
        "目标 PostgreSQL 数据库已存在数据，拒绝覆盖"
    );
    for entry in fs::read_dir(&cfg.state_dir)? {
        let e = entry?;
        ensure!(
            e.file_type()?.is_file()
                && matches!(
                    e.file_name().to_str(),
                    Some(".keep" | ".gitkeep" | ".reign.lock" | ".reign-serve.lock")
                ),
            "需要全新的 Reign 状态卷。旧版数据须用离线迁移工具导出"
        );
    }
    Ok(())
}
pub fn mark_volume(cfg: &Config, volume: &str) -> Result<()> {
    store::write_file(&cfg.state_dir.join("volume.id"), volume.as_bytes(), 0o600)?;
    File::open(&cfg.state_dir)?.sync_all()?;
    Ok(())
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    format: u32,
    reign: String,
    created: i64,
    issuer: String,
    platform: String,
    records: Vec<Record>,
}
fn regular(file: &Path, limit: u64) -> Result<Vec<u8>> {
    let attr = file.symlink_metadata()?;
    ensure!(attr.is_file() && attr.len() <= limit, "备份文件不符合要求");
    Ok(fs::read(file)?)
}
async fn records(db: &Db) -> Result<Vec<Record>> {
    let raw: Vec<(String, String)> =
        sqlx::query_as("SELECT service_id,record FROM installed ORDER BY service_id")
            .fetch_all(&db.pool)
            .await?;
    raw.into_iter()
        .map(|(id, json)| {
            let r: Record = serde_json::from_str(&json)?;
            ensure!(
                r.active.id() == id
                    && reign_package::valid_id(&id)
                    && store::safe_data_id(&r.data_id),
                "服务数据引用无效"
            );
            Ok(r)
        })
        .collect()
}
fn check_record(cfg: &Config, managed: &Path, r: &Record, platform: &str) -> Result<()> {
    let data = store::data_path(managed, r)?;
    resources::directory(&data, false)?;
    if r.installed {
        ensure!(
            r.active.manifest.manifest_version == 3 && platform == reign_package::platform(),
            "原生服务需要匹配的平台和 v3 签名包"
        );
        for desc in std::iter::once(&r.active).chain(r.previous.as_ref()) {
            store::check_package(
                managed,
                desc,
                &crate::manager::github::installed_keys(cfg, desc),
            )?;
        }
    }
    if !r.settings.is_empty() {
        resources::Key::existing(managed)?.resolve(&r.active.manifest, &r.settings)?;
    }
    Ok(())
}
pub async fn backup(cfg: &Config, db: &Db, storage: &str, output: &Path) -> Result<()> {
    ensure!(
        !output.try_exists()? && !output.is_symlink(),
        "目标已存在，拒绝覆盖"
    );
    let dir = parent(output).canonicalize()?;
    ensure!(
        !dir.starts_with(cfg.state_dir.canonicalize()?),
        "请选择状态卷之外的备份目录"
    );
    let temp = tempfile::Builder::new()
        .prefix(".reign-export-")
        .tempdir_in(&dir)?;
    let payload = temp.path().join("payload");
    directory(&payload)?;
    let managed = payload.join("managed");
    store::prepare(&managed)?;
    let root = cfg.data_dir();
    let items = records(db).await?;
    let objects = Objects::load(db, storage, &root).await?;
    let databases = payload.join("databases");
    let blobs = payload.join("objects");
    directory(&databases)?;
    directory(&blobs)?;
    if root.try_exists()? {
        resources::directory(&root, false)?;
        let key = resources::Key::existing(&root)?;
        store::write_file(
            &managed.join("settings.key"),
            &regular(&root.join("settings.key"), 32)?,
            0o600,
        )?;
        for r in &items {
            check_record(cfg, &root, r, &reign_package::platform())?;
            directory(&store::data_path(&managed, r)?)?;
            if r.installed {
                for d in std::iter::once(&r.active).chain(r.previous.as_ref()) {
                    let dest = managed.join("packages").join(&d.digest);
                    directory(&dest)?;
                    let bytes = regular(
                        &root.join("packages").join(&d.digest).join("bundle.reign"),
                        reign_package::MAX_PACKAGE as u64,
                    )?;
                    store::write_file(&dest.join("bundle.reign"), &bytes, 0o600)?;
                }
            }
            if r.active.manifest.manifest_version == 3
                && let Some(version) = r.active.manifest.schema()
            {
                let addr = postgres::database_url(db, &key, r).await?;
                postgres::verify(&addr, version).await?;
                postgres::dump(
                    &addr,
                    &databases.join(format!("{}.pgdump", r.data_id)),
                    false,
                )
                .await?;
            }
        }
        let backup_path = root.join("backups");
        if backup_path.try_exists()? {
            store::snapshot(&backup_path, &managed.join("backups"))?;
        }
    } else {
        ensure!(items.is_empty(), "状态卷缺少组件数据");
    }
    postgres::dump(&db.url, &payload.join("reign.pgdump"), true).await?;
    objects.archive_files(&blobs, false).await?;
    let meta = Metadata {
        format: 2,
        reign: env!("CARGO_PKG_VERSION").into(),
        created: chrono::Utc::now().timestamp(),
        issuer: cfg.issuer.clone(),
        platform: reign_package::platform(),
        records: items,
    };
    store::write_file(
        &payload.join("metadata.json"),
        &serde_json::to_vec(&meta)?,
        0o600,
    )?;
    for folder in [&databases, &blobs, &managed, &payload] {
        File::open(folder)?.sync_all()?;
    }
    let (digest, total) = store::tree_digest(&payload)?;
    store::write_file(&temp.path().join("SHA256"), digest.as_bytes(), 0o600)?;
    File::open(temp.path())?.sync_all()?;
    ensure!(
        !output.try_exists()? && !output.is_symlink(),
        "备份目录冲突"
    );
    fs::rename(temp.path(), output)?;
    File::open(dir)?.sync_all()?;
    audit::record(
        &mut *db.pool.acquire().await?,
        "cli",
        "reign",
        "volume.backup",
        "success",
        &digest,
    )
    .await?;
    println!("离线备份已创建（{total} 字节，SHA-256 {digest}），请妥善保管。");
    Ok(())
}

pub fn validate(input: &Path) -> Result<String> {
    resources::directory(input, false)?;
    let expected = String::from_utf8(regular(&input.join("SHA256"), 64)?)?;
    let (actual, _) = store::tree_digest(&input.join("payload"))?;
    ensure!(expected == actual, "备份校验失败，文件可能损坏或缺失");
    Ok(expected)
}
pub fn verify(cfg: &Config, input: &Path) -> Result<()> {
    let digest = validate(input)?;
    let payload = input.join("payload");
    let meta: Metadata =
        serde_json::from_slice(&regular(&payload.join("metadata.json"), 64 << 20)?)?;
    ensure!(
        meta.format == 2 && meta.issuer == cfg.issuer,
        "归档版本或账号来源不匹配"
    );
    let managed = payload.join("managed");
    resources::directory(&managed, false)?;
    let check = |dump: &Path| -> Result<()> {
        use std::io::Read;
        let mut head = [0; 5];
        File::open(dump)?.read_exact(&mut head)?;
        ensure!(&head == b"PGDMP", "PostgreSQL 归档不完整");
        Ok(())
    };
    check(&payload.join("reign.pgdump"))?;
    for r in &meta.records {
        check_record(cfg, &managed, r, &meta.platform)?;
        if r.active.manifest.manifest_version == 3 && r.active.manifest.schema().is_some() {
            check(
                &payload
                    .join("databases")
                    .join(format!("{}.pgdump", r.data_id)),
            )?;
        }
    }
    println!("备份完整性校验通过（SHA-256 {digest}）");
    Ok(())
}

/// Always import to a temporary controller database. A failing object upload
/// or invalid product migration must not leave a half-restored live database.
struct Stage {
    temp: tempfile::TempDir,
    db: Db,
    name: String,
    volume: String,
    storage: String,
    root: PathBuf,
    created: Vec<(String, String, String)>,
}
impl Stage {
    async fn new(cfg: &Config, target: &Db) -> Result<Self> {
        fresh(cfg, target).await?;
        target.secure().await?;
        let name = format!(
            "rgstage_{}",
            &reign_package::hash(secret().as_bytes())[..24]
        );
        let mut addr = crate::db::validate_url(&target.url)?;
        addr.set_path(&name);
        let temp = tempfile::Builder::new()
            .prefix(".reign-import-")
            .tempdir_in(&cfg.state_dir)?;
        let root = temp.path().join("managed");
        store::prepare(&root)?;
        sqlx::query(&format!("CREATE DATABASE {name} TEMPLATE template0"))
            .execute(&target.pool)
            .await?;
        let conn = async {
            let db = Db::connect_to(addr.as_str()).await?;
            db.secure().await?;
            Ok::<_, anyhow::Error>(db)
        }
        .await;
        let db = match conn {
            Ok(db) => db,
            Err(e) => {
                sqlx::query(&format!("DROP DATABASE {name} WITH (FORCE)"))
                    .execute(&target.pool)
                    .await?;
                return Err(e);
            }
        };
        Ok(Self {
            temp,
            db,
            name,
            volume: secret(),
            storage: secret(),
            root,
            created: vec![],
        })
    }
    async fn publish(&self, cfg: &Config, target: &Db) -> Result<()> {
        let file = self.temp.path().join("verified.pgdump");
        postgres::dump(&self.db.url, &file, false).await?;
        ensure!(
            target.empty().await? && !cfg.data_dir().try_exists()? && !cfg.data_dir().is_symlink(),
            "目标卷或 PostgreSQL 数据库已被使用"
        );
        fs::rename(&self.root, cfg.data_dir())?;
        let result = async {
            mark_volume(cfg, &self.volume)?;
            postgres::restore(&target.url, &file).await?;
            Ok(())
        }
        .await;
        if result.is_err() && target.empty().await? {
            let _ = fs::remove_file(cfg.state_dir.join("volume.id"));
            fs::rename(cfg.data_dir(), &self.root)?;
        }
        result
    }
    async fn finish(self, target: &Db, result: Result<()>) -> Result<()> {
        if result.is_err() && target.empty().await.unwrap_or(false) {
            // Never derive the cleanup set from a restored catalog. Only this
            // operation's newly generated names are eligible for retirement.
            for (id, data, name) in &self.created {
                if postgres::retire(&self.db, id, data, Some(name))
                    .await
                    .is_err()
                {
                    eprintln!("无法清理临时业务库 {name}，请核对实例归属");
                }
            }
            if let Ok(storage) = Objects::load(&self.db, &self.storage, &self.root).await {
                let _ = sqlx::query("DELETE FROM service_files")
                    .execute(&self.db.pool)
                    .await;
                let _ = storage.gc(true).await;
            }
        }
        self.db.pool.close().await;
        sqlx::query(&format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .execute(&target.pool)
            .await?;
        result
    }
}

pub async fn restore(cfg: &Config, db: &Db, input: &Path) -> Result<()> {
    let source = input.canonicalize()?;
    ensure!(
        !cfg.state_dir.canonicalize()?.starts_with(&source),
        "不能覆盖备份目录"
    );
    verify(cfg, input)?;
    let digest = validate(input)?;
    let payload = source.join("payload");
    let mut stage = Stage::new(cfg, db).await?;
    let result = async {
        postgres::restore(&stage.db.url, &payload.join("reign.pgdump")).await?;
        let pool = &stage.db.pool;
        let format = sqlx::query_scalar::<_, i32>("SELECT format FROM reign_state WHERE id=1")
            .fetch_one(pool)
            .await?;
        ensure!(format == crate::db::SCHEMA, "数据库格式不受支持");
        let contains_credentials =
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM service_databases)")
                .fetch_one(pool)
                .await?;
        ensure!(!contains_credentials, "备份包含失效的数据库身份");
        sqlx::raw_sql(
            "DELETE FROM pending;
             DELETE FROM sessions;
             DELETE FROM grants;
             DELETE FROM codes;
             DELETE FROM devices;
             DELETE FROM portals;
             DELETE FROM service_blobs b WHERE pending OR NOT EXISTS(
               SELECT FROM service_files f WHERE f.blob_id=b.id
             );",
        )
        .execute(pool)
        .await?;
        sqlx::query("UPDATE reign_state SET volume_id=$1,storage_id=$2 WHERE id=1")
            .bind(&stage.volume)
            .bind(&stage.storage)
            .execute(pool)
            .await?;
        store::snapshot(&payload.join("managed"), &stage.root)?;
        let objects = Objects::load(&stage.db, &stage.storage, &stage.root).await?;
        objects
            .archive_files(&payload.join("objects"), true)
            .await?;
        let key = resources::Key::load(&stage.root)?;
        for r in records(&stage.db).await? {
            check_record(cfg, &stage.root, &r, &reign_package::platform())?;
            if r.active.manifest.manifest_version == 3
                && let Some(version) = r.active.manifest.schema()
            {
                let name = postgres::new_name();
                stage
                    .created
                    .push((r.active.id().to_owned(), r.data_id.clone(), name.clone()));
                let addr = postgres::create(&stage.db, &key, &r, &name).await?;
                let file = payload
                    .join("databases")
                    .join(format!("{}.pgdump", r.data_id));
                postgres::restore(&addr, &file).await?;
                postgres::verify(&addr, version).await?;
            }
        }
        audit::record(
            &mut *pool.acquire().await?,
            "cli",
            "reign",
            "volume.restore",
            "success",
            &digest,
        )
        .await?;
        ensure!(validate(input)? == digest, "恢复期间备份发生变化");
        stage.publish(cfg, db).await
    }
    .await;
    stage.finish(db, result).await?;
    println!("已恢复至新卷和独立 PostgreSQL 数据库。旧登录与入口失效，请重新创建管理入口。");
    Ok(())
}
