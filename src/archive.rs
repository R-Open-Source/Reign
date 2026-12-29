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
use rusqlite::{Connection, OpenFlags, OptionalExtension};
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
/// Offline operations acquire it exclusively before opening or creating SQLite.
pub fn lock(cfg: &Config, offline: bool, serve: bool) -> Result<Vec<File>> {
    let dir = parent(&cfg.database);
    directory(dir)?;
    ensure!(
        cfg.database
            .file_name()
            .is_some_and(|n| n != "managed" && n != ".reign.lock" && n != ".reign-serve.lock"),
        "数据库文件名与内部目录冲突"
    );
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

fn sidecars(path: &Path) -> Result<Vec<PathBuf>> {
    let file = path.file_name().context("数据库路径无效")?;
    Ok(["", "-wal", "-shm", "-journal"]
        .iter()
        .map(|s| {
            let mut name = file.to_owned();
            name.push(s);
            path.with_file_name(name)
        })
        .collect())
}
pub fn check_volume(cfg: &Config) -> Result<()> {
    let existing = cfg.database.try_exists()?;
    for path in sidecars(&cfg.database)? {
        ensure!(
            !path.is_symlink() && (!path.try_exists()? || (existing && path.is_file())),
            "数据库或其日志文件无效"
        );
    }
    ensure!(
        existing || (!cfg.data_dir().try_exists()? && !cfg.data_dir().is_symlink()),
        "已存在服务数据但缺少账号库，拒绝初始化"
    );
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
}
fn regular(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let attr = path.symlink_metadata()?;
    ensure!(attr.is_file() && attr.len() <= limit, "备份文件无效");
    Ok(fs::read(path)?)
}
fn connection(path: &Path, writable: bool) -> Result<Connection> {
    ensure!(path.symlink_metadata()?.is_file(), "缺少账号库");
    let flags = if writable {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    };
    let db = Connection::open_with_flags(path, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA foreign_keys=ON;")?;
    Ok(db)
}
fn check_db(cfg: &Config, db: &Connection) -> Result<()> {
    ensure!(
        db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? == "ok",
        "账号库完整性检查失败"
    );
    ensure!(
        !db.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "账号库外键检查失败"
    );
    let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(version == 3, "备份中账号库版本不受支持");
    ensure!(
        db.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |r| r
            .get::<_, bool>(0))?,
        "未初始化的账号库"
    );
    let bound: Option<String> = db
        .query_row("SELECT issuer FROM server_identity WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    ensure!(
        bound.as_ref().is_none_or(|s| s == &cfg.issuer),
        "备份与当前 issuer 不一致"
    );
    Ok(())
}
fn validate_payload(cfg: &Config, payload: &Path, preparing: bool) -> Result<()> {
    let meta: Metadata = serde_json::from_slice(&regular(&payload.join("metadata.json"), 16384)?)?;
    ensure!(
        meta.format == 1 && meta.issuer == cfg.issuer,
        "备份格式或 issuer 不匹配"
    );
    let db = connection(&payload.join("reign.sqlite3"), false)?;
    check_db(cfg, &db)?;
    let root = payload.join("managed");
    resources::directory(&root, false)?;
    let mut st = db.prepare("SELECT service_id,record FROM installed")?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let record: Record = serde_json::from_str(&row.get::<_, String>(1)?)?;
        ensure!(record.active.id() == id, "服务标识不匹配");
        let data = store::data_path(&root, &record)?;
        resources::directory(&data, false)?;
        if record.installed {
            ensure!(
                meta.platform == reign_package::platform(),
                "已安装原生组件的快照需在同平台恢复"
            );
            for desc in std::iter::once(&record.active).chain(record.previous.as_ref()) {
                store::check_package(&root, desc, &cfg.publishers)?;
            }
        }
        if let Some(version) = record.active.manifest.schema() {
            // Recover a pending WAL in the staged copy only. Existing archives
            // must verify successfully without writing a single byte.
            if preparing {
                resources::check_schema(&data, version)?;
            }
            resources::check_archived_schema(&data, version)?;
        }
        if record.active.manifest.file_policy().files {
            resources::directory(&data.join("files"), false)?;
        }
        if !record.settings.is_empty() {
            let key = resources::Key::existing(&root)?;
            key.resolve(&record.active.manifest, &record.settings)?;
        }
    }
    let mut st = db.prepare("SELECT service_id,id FROM service_backups")?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let key: String = row.get(1)?;
        ensure!(
            reign_package::valid_id(&id) && store::safe_data_id(&key),
            "备份引用无效"
        );
        resources::directory(&root.join("backups").join(id).join(key), false)?;
        ensure!(root.join("settings.key").is_file(), "缺少配置密钥");
    }
    Ok(())
}
fn check_destination(path: &Path) -> Result<()> {
    ensure!(
        !path.try_exists()? && !path.is_symlink(),
        "目标已存在，拒绝覆盖"
    );
    Ok(())
}

pub fn backup(cfg: &Config, output: &Path) -> Result<()> {
    check_volume(cfg)?;
    check_destination(output)?;
    let output_dir = parent(output)
        .canonicalize()
        .context("请先创建备份的父目录")?;
    let volume = parent(&cfg.database).canonicalize()?;
    ensure!(!output_dir.starts_with(&volume), "请选择数据卷外的备份目录");
    let live = connection(&volume.join(cfg.database.file_name().unwrap()), false)?;
    let source_version: i64 = live.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!((1..=3).contains(&source_version), "账号库版本不兼容");
    let tmp = tempfile::Builder::new()
        .prefix(".reign-backup-")
        .tempdir_in(&output_dir)?;
    let payload = tmp.path().join("payload");
    directory(&payload)?;
    let core = payload.join("reign.sqlite3");
    live.backup(rusqlite::MAIN_DB, &core, rusqlite::backup::NO_PROGRESS)?;
    drop(live);
    {
        let mut snapshot = connection(&core, true)?;
        snapshot.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;")?;
        // Upgrade only the backup copy when archiving an older installation.
        Db::migrate(&mut snapshot)?;
        check_db(cfg, &snapshot)?;
    }
    File::open(&core)?.sync_all()?;
    let src = volume.join("managed");
    let dst = payload.join("managed");
    directory(&dst)?;
    if src.try_exists()? || src.is_symlink() {
        resources::directory(&src, false)?;
        for name in ["services", "backups"] {
            let path = src.join(name);
            if path.try_exists()? || path.is_symlink() {
                store::snapshot(&path, &dst.join(name), false)?
            }
        }
        // The executable cache is rebuilt from the verified package on start.
        // Never archive an unreferenced candidate left behind by a crash.
        let db = connection(&core, false)?;
        let mut stmt = db.prepare("SELECT record FROM installed")?;
        let packages = dst.join("packages");
        directory(&packages)?;
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let record: Record = serde_json::from_str(&row?)?;
            if !record.installed {
                continue;
            }
            resources::directory(&src.join("packages"), false)?;
            for desc in std::iter::once(&record.active).chain(record.previous.as_ref()) {
                ensure!(
                    desc.digest.len() == 64 && desc.digest.bytes().all(|b| b.is_ascii_hexdigit()),
                    "服务包标识无效"
                );
                let item = src.join("packages").join(&desc.digest);
                resources::directory(&item, false)?;
                let target = packages.join(&desc.digest);
                directory(&target)?;
                let signed = regular(
                    &item.join("bundle.reign"),
                    reign_package::MAX_PACKAGE as u64,
                )?;
                store::write_file(&target.join("bundle.reign"), &signed, 0o600)?;
                File::open(target)?.sync_all()?;
            }
        }
        File::open(packages)?.sync_all()?;
        let key = src.join("settings.key");
        if key.try_exists()? || key.is_symlink() {
            resources::Key::existing(&src)?;
            store::write_file(&dst.join("settings.key"), &regular(&key, 32)?, 0o600)?;
        }
    }
    File::open(&dst)?.sync_all()?;
    let meta = Metadata {
        format: 1,
        reign: env!("CARGO_PKG_VERSION").into(),
        issuer: cfg.issuer.clone(),
        created: chrono::Utc::now().timestamp(),
        platform: reign_package::platform(),
    };
    store::write_file(
        &payload.join("metadata.json"),
        &serde_json::to_vec_pretty(&meta)?,
        0o600,
    )?;
    File::open(&payload)?.sync_all()?;
    validate_payload(cfg, &payload, true)?;
    let (digest, total) = store::tree_digest(&payload)?;
    store::write_file(&tmp.path().join("SHA256"), digest.as_bytes(), 0o600)?;
    File::open(tmp.path())?.sync_all()?;
    check_destination(output)?;
    fs::rename(tmp.path(), output)?;
    File::open(output_dir)?.sync_all()?;
    if source_version == 3 {
        let db = connection(&volume.join(cfg.database.file_name().unwrap()), true)?;
        audit::record(&db, "cli", "reign", "volume.backup", "success", &digest)?;
    }
    println!("离线备份已创建（{total} 字节，SHA-256 {digest}）。请保护其中的身份与配置密钥。");
    Ok(())
}

fn checksum(input: &Path) -> Result<String> {
    resources::directory(input, false)?;
    let s = String::from_utf8(regular(&input.join("SHA256"), 64)?)?;
    ensure!(
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "无效的备份摘要"
    );
    Ok(s)
}
fn validate(cfg: &Config, payload: &Path, digest: &str) -> Result<u64> {
    let (actual, total) = store::tree_digest(payload)?;
    ensure!(actual == digest, "备份校验失败，文件已损坏或缺失");
    validate_payload(cfg, payload, false)?;
    Ok(total)
}
pub fn verify(cfg: &Config, input: &Path) -> Result<()> {
    let digest = checksum(input)?;
    let total = validate(cfg, &input.canonicalize()?.join("payload"), &digest)?;
    println!("离线备份校验通过（{total} 字节，SHA-256 {digest}）");
    Ok(())
}

pub fn restore(cfg: &Config, input: &Path) -> Result<()> {
    for p in sidecars(&cfg.database)? {
        check_destination(&p)?
    }
    check_destination(&cfg.data_dir())?;
    let digest = checksum(input)?;
    let source = input.canonicalize()?.join("payload");
    let dest = parent(&cfg.database).canonicalize()?;
    ensure!(!dest.starts_with(&source), "不能恢复到备份目录中");
    let stage = tempfile::Builder::new()
        .prefix(".reign-restore-")
        .tempdir_in(&dest)?;
    let payload = stage.path().join("payload");
    store::snapshot(&source, &payload, false)?;
    // Verify the bytes we are actually about to publish, not just the input.
    validate(cfg, &payload, &digest)?;
    let core = payload.join("reign.sqlite3");
    let managed = payload.join("managed");
    {
        let mut db = connection(&core, true)?;
        let tx = db.transaction()?;
        // A time-travel restore must not re-enable a revoked login or device.
        tx.execute_batch(
            "DELETE FROM pending; DELETE FROM sessions; DELETE FROM codes;
            DELETE FROM devices; DELETE FROM grants; DELETE FROM portals;",
        )?;
        audit::record(&tx, "cli", "reign", "volume.restore", "success", &digest)?;
        tx.commit()?;
        check_db(cfg, &db)?;
        let mut stmt = db.prepare("SELECT record FROM installed")?;
        for row in stmt.query_map([], |r| r.get::<_, String>(0))? {
            let r: Record = serde_json::from_str(&row?)?;
            if let Some(version) = r.active.manifest.schema() {
                resources::check_schema(&store::data_path(&managed, &r)?, version)?;
            }
        }
    }
    File::open(&core)?.sync_all()?;
    for p in sidecars(&cfg.database)? {
        check_destination(&p)?
    }
    check_destination(&cfg.data_dir())?;
    fs::rename(&managed, cfg.data_dir())?;
    File::open(&dest)?.sync_all()?;
    if let Err(err) = fs::rename(&core, &cfg.database) {
        let _ = fs::rename(cfg.data_dir(), &managed);
        return Err(err.into());
    }
    File::open(dest)?.sync_all()?;
    println!("已恢复到新数据卷。旧会话、授权和入口已撤销，请重新创建管理入口。");
    Ok(())
}
