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
use rusqlite::{OptionalExtension, params};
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
            && self.manifest_version <= m.manifest_version
            && (self.data_version == m.data_version || m.migrate_from.contains(&self.data_version))
            && self.schema <= m.schema()
            && (!self.files || m.file_policy().files)
            && (m.manifest_version == 2 || !self.needs_migration(r))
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
    let service = service.to_owned();
    db.run(move |db| {
        let mut st = db.prepare(
            "SELECT id,service_id,datetime(created,'unixepoch'),release,reason,size,digest,
            publisher,app_id,manifest_version,data_version,schema_version,has_files,settings
            FROM service_backups WHERE service_id=? ORDER BY created DESC,rowid DESC LIMIT 100",
        )?;
        let mut rows = st.query([service])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(Backup {
                id: r.get(0)?,
                service: r.get(1)?,
                at: r.get(2)?,
                release: r.get(3)?,
                reason: r.get(4)?,
                size: r.get(5)?,
                digest: r.get(6)?,
                publisher: r.get(7)?,
                product: r.get(8)?,
                manifest_version: r.get(9)?,
                data_version: r.get(10)?,
                schema: r.get(11)?,
                files: r.get(12)?,
                settings: serde_json::from_str(&r.get::<_, String>(13)?).context("备份配置无效")?,
            });
        }
        Ok(out)
    })
    .await
}
pub async fn create(app: &Shared, r: &Record, actor: &Session, reason: &'static str) -> Result<()> {
    let root = app.managed.root.clone();
    let rec = r.clone();
    let id = secret();
    let dest = location(&root, r.active.id(), &id)?;
    if dest.try_exists().context("无法检查备份目录")? || dest.is_symlink() {
        return Err(Error::bad("备份目录冲突"));
    }
    // The same lifecycle lock guards creation and reap. An interruption leaves
    // an unreferenced, explicitly journaled directory for the next startup.
    let candidate = id.clone();
    let service = r.active.id().to_owned();
    let session = actor.clone();
    app.db
        .write(move |tx| {
            session.check(tx)?;
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM service_backups WHERE service_id=?",
                [&service],
                |r| r.get(0),
            )?;
            if count >= 100 {
                return Err(Error::bad("备份已达上限，请先清理旧备份。"));
            }
            tx.execute(
                "INSERT INTO retired_backups VALUES(?,?)",
                params![service, candidate],
            )?;
            Ok(())
        })
        .await?;
    let (digest, size, reason) = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
        let parent = dest.parent().unwrap();
        let src = store::data_path(&root, &rec)?;
        // Restoring a good copy must still work after a database is lost or
        // corrupt. Preserve any readable bytes separately, never offer them as
        // a known good recovery point. Unsafe paths and copy failures abort.
        let checked = store::check_data(&src, &rec);
        let reason = match checked {
            Ok(()) => reason,
            Err(_) if reason == "before-restore" => "damaged",
            Err(err) => return Err(err),
        };
        if src.try_exists()? {
            store::snapshot(
                &src,
                &dest,
                reason != "manual" && rec.active.manifest.file_policy().files,
            )?;
        } else {
            ensure!(reason == "damaged" && !src.is_symlink(), "服务数据目录缺失");
            resources::directory(&dest, true)?;
        }
        let (digest, size) = store::tree_digest(&dest)?;
        fs::File::open(parent)?.sync_all()?;
        Ok((digest, size, reason))
    })
    .await??;
    let actor = actor.clone();
    let r = r.clone();
    app.db.write(move|tx|{
        actor.check(tx)?;
        let m=&r.active.manifest;
        tx.execute("DELETE FROM retired_backups WHERE service_id=? AND id=?",params![m.service_id,id])?;
        tx.execute("INSERT INTO service_backups(id,service_id,reason,release,publisher,app_id,manifest_version,data_version,
              schema_version,has_files,settings,size,digest) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![id,m.service_id,reason,m.release.to_string(),r.active.publisher,m.app_id,m.manifest_version,m.data_version,
            m.schema(),m.file_policy().files,serde_json::to_string(&r.settings).context("配置序列化失败")?,
            i64::try_from(size).context("备份过大")?,digest])?;
        crate::audit::record(tx,&actor.user.username,&m.service_id,"backup.create","success",&id)?;
        Ok(())
    }).await
}
pub fn restore(root: &Path, b: &Backup, r: &Record) -> anyhow::Result<()> {
    ensure!(b.compatible(r), "备份与当前服务格式不兼容");
    let source = location(root, &b.service, &b.id)?;
    let dest = store::data_path(root, r)?;
    store::directory_parent(&dest)?;
    // Copy into a new, journaled generation. Verify the bytes that would go live.
    store::snapshot(&source, &dest, false)?;
    let (digest, n) = store::tree_digest(&dest)?;
    ensure!(
        digest == b.digest && i64::try_from(n)? == b.size,
        "备份不完整，原数据保持不变"
    );
    if let Some(v) = b.schema {
        resources::check_schema(&dest, v)?
    }
    if b.files {
        resources::directory(&dest.join("files"), false)?;
    }
    let mode = if b.needs_migration(r) {
        resources::Mode::Create
    } else {
        resources::Mode::Existing
    };
    resources::provision(root, &dest, &r.active.manifest, mode)?;
    fs::File::open(dest.parent().unwrap())?.sync_all()?;
    Ok(())
}

/// Delete an explicitly selected backup only. Never accept a path from the UI.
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
        return Err(Error::bad("该服务不可用或正在变更"));
    }
    location(&app.managed.root, &service, &id)?;
    app.db
        .write(move |tx| {
            session.check(tx)?;
            let exists = tx
                .query_row(
                    "SELECT 1 FROM service_backups WHERE service_id=? AND id=?",
                    params![service, id],
                    |_| Ok(()),
                )
                .optional()?;
            if exists.is_none() {
                return Err(Error::bad("找不到指定备份。"));
            }
            // Retire the directory durably before deleting any bytes.
            tx.execute(
                "DELETE FROM service_backups WHERE service_id=? AND id=?",
                params![service, id],
            )?;
            tx.execute(
                "INSERT INTO retired_backups VALUES(?,?)",
                params![service, id],
            )?;
            crate::audit::record(
                tx,
                &session.user.username,
                &service,
                "backup.delete",
                "success",
                &id,
            )?;
            Ok(())
        })
        .await?;
    reap(&app.db, &app.managed.root).await
}

pub async fn reap(db: &Db, root: &Path) -> Result<()> {
    let rows=db.run(|db|{
        let mut st=db.prepare("SELECT service_id,id FROM retired_backups r WHERE NOT EXISTS(SELECT 1 FROM service_backups WHERE id=r.id)")?;
        Ok(st.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?)
    }).await?;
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
        db.write(move |tx| {
            tx.execute(
                "DELETE FROM retired_backups WHERE service_id=? AND id=?",
                params![service, id],
            )?;
            Ok(())
        })
        .await?;
    }
    Ok(())
}
