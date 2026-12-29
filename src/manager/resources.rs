// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Host-side resource provisioning. Mount paths are derived only from host state.
use super::{Record, store};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reign_package::{Kind, Manifest};
use reign_service::{DatabaseInfo, FileStore, Resources};
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum SettingValue {
    Public(Value),
    Sealed(String),
}
pub type Settings = BTreeMap<String, SettingValue>;

pub struct Key(LessSafeKey);
impl Key {
    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join("settings.key");
        if !path.try_exists()? {
            let key = Zeroizing::new(rand::random::<[u8; 32]>());
            store::write_file(&path, &*key, 0o600)?;
            fs::File::open(root)?.sync_all()?;
        }
        Self::existing(root)
    }
    pub fn existing(root: &Path) -> Result<Self> {
        let path = root.join("settings.key");
        let attr = path.symlink_metadata()?;
        ensure!(attr.is_file() && attr.len() == 32, "配置密钥文件无效");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                attr.permissions().mode() & 0o077 == 0,
                "配置密钥必须仅限所有者读取"
            );
        }
        let raw = Zeroizing::new(fs::read(path)?);
        Ok(Self(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &raw).map_err(|_| anyhow::anyhow!("配置密钥无效"))?,
        )))
    }
    fn aad(service: &str, name: &str) -> Aad<Vec<u8>> {
        Aad::from(format!("reign-settings-v1\0{service}\0{name}").into_bytes())
    }
    fn seal(&self, service: &str, name: &str, text: &str) -> Result<String> {
        let nonce = rand::random::<[u8; 12]>();
        let mut buf = Zeroizing::new(text.as_bytes().to_vec());
        self.0
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Self::aad(service, name),
                &mut *buf,
            )
            .map_err(|_| anyhow::anyhow!("配置加密失败"))?;
        Ok(B64.encode([nonce.as_slice(), buf.as_slice()].concat()))
    }
    fn open(&self, service: &str, name: &str, sealed: &str) -> Result<String> {
        let mut raw = Zeroizing::new(B64.decode(sealed)?);
        ensure!(raw.len() >= 28, "配置损坏");
        let (nonce, body) = raw.split_at_mut(12);
        let bytes = self
            .0
            .open_in_place(
                Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow::anyhow!("配置损坏"))?,
                Self::aad(service, name),
                body,
            )
            .map_err(|_| anyhow::anyhow!("配置无法解密"))?;
        Ok(std::str::from_utf8(bytes)?.into())
    }
    pub fn updated(
        &self,
        record: &Record,
        mut fields: BTreeMap<String, String>,
    ) -> Result<Settings> {
        let mut values = record.settings.clone();
        for (key, definition) in &record.active.manifest.config {
            let Some(raw) = fields.remove(&format!("value.{key}")) else {
                continue;
            };
            if definition.kind == Kind::Secret {
                let raw = Zeroizing::new(raw);
                let clear = fields.remove(&format!("clear.{key}"));
                if let Some(s) = clear {
                    ensure!(s == "yes" && raw.is_empty(), "清空密钥时不能同时设置新值");
                    values.remove(key);
                } else if !raw.is_empty() {
                    ensure!(
                        raw.len() <= 1024
                            && !raw.trim().is_empty()
                            && !raw.chars().any(char::is_control),
                        "无效密钥"
                    );
                    values.insert(
                        key.clone(),
                        SettingValue::Sealed(self.seal(record.active.id(), key, &raw)?),
                    );
                }
            } else {
                let value = definition.parse(&raw).context("配置值不符合声明")?;
                values.insert(key.clone(), SettingValue::Public(value));
            }
        }
        ensure!(fields.is_empty(), "未知的配置项");
        self.resolve(&record.active.manifest, &values)?;
        Ok(values)
    }
    pub fn resolve(
        &self,
        manifest: &Manifest,
        values: &Settings,
    ) -> Result<BTreeMap<String, Value>> {
        let mut config = BTreeMap::new();
        for (k, v) in &manifest.config {
            let value = match (v.kind, values.get(k)) {
                (Kind::Secret, None) => continue,
                (Kind::Secret, Some(SettingValue::Sealed(s))) => {
                    Value::String(self.open(&manifest.service_id, k, s)?)
                }
                (_, Some(SettingValue::Public(x))) if v.kind != Kind::Secret => x.clone(),
                (_, None) => v.default.clone(),
                _ => anyhow::bail!("配置类型不兼容"),
            };
            ensure!(v.accepts(&value), "配置值不兼容");
            config.insert(k.clone(), value);
        }
        ensure!(
            serde_json::to_vec(&config)?.len() <= 32 * 1024,
            "配置总长度超限"
        );
        Ok(config)
    }
}

pub fn directory(path: &Path, create: bool) -> Result<()> {
    if create && !path.try_exists()? {
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(path)?;
    }
    ensure!(path.symlink_metadata()?.is_dir(), "资源目录无效");
    Ok(())
}

pub fn cache(root: &Path, id: &str) -> Result<PathBuf> {
    ensure!(reign_package::valid_id(id), "无效服务 ID");
    directory(&root.join("cache"), false)?;
    Ok(root.join("cache").join(id))
}

fn sql_path(path: &Path, create: bool) -> Result<PathBuf> {
    let dir = path.join("database");
    directory(&dir, create)?;
    let p = dir.join("service.sqlite3");
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let file = dir.join(format!("service.sqlite3{suffix}"));
        if file.try_exists()? || file.is_symlink() {
            ensure!(file.symlink_metadata()?.is_file(), "非法数据库文件");
        } else if suffix.is_empty() {
            ensure!(create, "缺少已初始化的组件数据库")
        }
    }
    Ok(p)
}
fn sqlite(path: &Path, create: bool) -> Result<Connection> {
    let p = sql_path(path, create)?;
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE
    }
    let db = Connection::open_with_flags(p, flags)?;
    db.busy_timeout(std::time::Duration::from_secs(4))?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;")?;
    Ok(db)
}

pub fn check_schema(path: &Path, expected: u32) -> Result<()> {
    validate_sqlite(&sqlite(path, false)?, expected)
}
/// Use only for a closed and checkpointed copy. No journal or shm files can
/// be created while verifying an archive mounted read-only.
pub fn check_archived_schema(path: &Path, expected: u32) -> Result<()> {
    let p = sql_path(path, false)?;
    ensure!(
        !p.with_file_name("service.sqlite3-wal").try_exists()?,
        "备份数据库仍有未合并的日志"
    );
    let mut uri = url::Url::from_file_path(p).map_err(|_| anyhow::anyhow!("归档路径无效"))?;
    uri.set_query(Some("immutable=1"));
    let db = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF;")?;
    validate_sqlite(&db, expected)
}
fn validate_sqlite(db: &Connection, expected: u32) -> Result<()> {
    let version = db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))?;
    ensure!(version == expected, "组件数据库结构版本与清单不符");
    ensure!(
        db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? == "ok",
        "组件数据库完整性检查失败"
    );
    Ok(())
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    // Only the host may initialize a database, in a new generation.
    Create,
    // A candidate can upgrade an existing staged copy before registration.
    Upgrade(Option<reign_service::PreviousData>),
    Existing,
}
pub fn provision(root: &Path, path: &Path, manifest: &Manifest, mode: Mode) -> Result<Resources> {
    let create = mode == Mode::Create;
    let mut spec = Resources::default();
    spec.data_version = manifest.data_version;
    if let Mode::Upgrade(previous) = mode {
        spec.previous = previous;
    }
    if let Some(version) = manifest.schema() {
        let db = sqlite(path, create)?;
        let schema = db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))?;
        ensure!(
            schema <= version && (mode != Mode::Existing || schema == version),
            "拒绝打开不兼容数据库"
        );
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
        spec.database = Some(DatabaseInfo {
            path: sql_path(path, false)?,
            schema_version: version,
        });
    }
    let policy = manifest.file_policy();
    if policy.files {
        let dir = path.join("files");
        directory(&dir, create)?;
        let store = FileStore::new(dir, policy.max_size_mb.map(|n| n * 1024 * 1024));
        if let Some(limit) = store.quota_bytes() {
            ensure!(store.used_bytes()? <= limit, "已有文件超过新版本限额")
        }
        spec.files = Some(store);
    }
    if policy.cache {
        let dir = cache(root, &manifest.service_id)?;
        directory(&dir, true)?;
        spec.cache = Some(FileStore::new(
            dir,
            Some(policy.cache_max_mb.unwrap_or(256) * 1024 * 1024),
        ));
    }
    spec.audit_enabled = manifest.audit.as_ref().is_some_and(|a| a.enabled);
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn seal_is_scoped_to_service_and_key() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let key = Key::load(temp.path())?;
        let text = "temporary-fixture-credential";
        let blob = key.seal("reader", "pin", text)?;
        assert_ne!(blob, key.seal("reader", "pin", text)?);
        assert!(!blob.contains(text));
        assert!(key.open("other", "pin", &blob).is_err());
        assert!(key.open("reader", "other", &blob).is_err());
        assert_eq!(Key::load(temp.path())?.open("reader", "pin", &blob)?, text);
        Ok(())
    }
}
