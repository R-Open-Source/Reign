// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Whole-object writes. A published object is never opened for in-place writes.
//! This lets Reign share immutable files safely across staged service releases.
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileStore {
    root: PathBuf,
    quota: Option<u64>,
    #[serde(skip)]
    used: Arc<Mutex<Option<u64>>>,
}

fn valid(s: &str) -> bool {
    (1..=180).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
}
fn regular_size(path: &Path) -> Result<Option<u64>> {
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(Some(meta.len())),
        Ok(_) => bail!("expected a regular file"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn directory(dir: &Path) -> Result<()> {
    ensure!(
        dir.symlink_metadata()?.is_dir(),
        "expected a real directory"
    );
    Ok(())
}

impl FileStore {
    /// Called by the Reign host when issuing a bootstrap.
    pub fn new(root: PathBuf, quota: Option<u64>) -> Self {
        Self {
            root,
            quota,
            used: Default::default(),
        }
    }
    pub fn quota_bytes(&self) -> Option<u64> {
        self.quota
    }
    fn path(&self, space: &str, key: &str, create: bool) -> Result<PathBuf> {
        ensure!(
            valid(space) && valid(key),
            "invalid storage namespace or key"
        );
        directory(&self.root)?;
        let dir = self.root.join(space);
        if create
            && let Err(e) = fs::create_dir(&dir)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e.into());
        }
        match directory(&dir) {
            Ok(()) => {}
            Err(e)
                if !create
                    && e.downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
            Err(e) => return Err(e),
        }
        Ok(dir.join(key))
    }
    pub fn open(&self, space: &str, key: &str) -> Result<Option<File>> {
        let file = self.path(space, key, false)?;
        if regular_size(&file)?.is_none() {
            return Ok(None);
        }
        Ok(Some(File::open(file)?))
    }
    /// Keys in this namespace, in lexical order.
    pub fn list(&self, space: &str) -> Result<Vec<String>> {
        let path = self.path(space, "index", false)?;
        let dir = path.parent().unwrap();
        if !dir.try_exists()? {
            return Ok(Vec::new());
        }
        let mut keys = Vec::new();
        for e in fs::read_dir(dir)? {
            let e = e?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid storage key"))?;
            if name.starts_with(".reign-staging-") {
                continue;
            }
            ensure!(
                valid(&name) && e.file_type()?.is_file(),
                "invalid storage entry"
            );
            keys.push(name)
        }
        keys.sort();
        Ok(keys)
    }
    fn measure(&self) -> Result<u64> {
        directory(&self.root)?;
        let mut size = 0u64;
        for group in fs::read_dir(&self.root)? {
            let group = group?;
            ensure!(group.file_type()?.is_dir(), "invalid namespace");
            for e in fs::read_dir(group.path())? {
                let e = e?;
                ensure!(e.file_type()?.is_file(), "unexpected file type");
                size = size
                    .checked_add(e.metadata()?.len())
                    .context("storage overflow")?;
            }
        }
        Ok(size)
    }
    pub fn used_bytes(&self) -> Result<u64> {
        let mut guard = self
            .used
            .lock()
            .map_err(|_| anyhow::anyhow!("storage lock failed"))?;
        let size = self.measure()?;
        *guard = Some(size);
        Ok(size)
    }
    /// Consume a stream without buffering it in memory. On error the old object survives.
    /// Use spawn_blocking for file work in an async request handler.
    pub fn put(&self, space: &str, key: &str, source: impl Read) -> Result<u64> {
        let file = self.path(space, key, true)?;
        let dir = file.parent().unwrap();
        let mut guard = self
            .used
            .lock()
            .map_err(|_| anyhow::anyhow!("storage lock failed"))?;
        let old = regular_size(&file)?.unwrap_or(0);
        let size = match *guard {
            Some(size) => size,
            None => self.measure()?,
        };
        let base = size.checked_sub(old).context("unexpected storage change")?;
        let free = self
            .quota
            .unwrap_or(u64::MAX)
            .checked_sub(base)
            .context("storage quota exceeded")?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".reign-staging-")
            .tempfile_in(dir)?;
        let written = io::copy(&mut source.take(free.saturating_add(1)), &mut tmp)?;
        ensure!(written <= free, "storage quota exceeded");
        tmp.flush()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o400))?;
        }
        tmp.as_file().sync_all()?;
        tmp.persist(&file)?;
        *guard = Some(base + written);
        File::open(dir)?.sync_all()?;
        File::open(&self.root)?.sync_all()?;
        Ok(written)
    }
    pub fn remove(&self, space: &str, key: &str) -> Result<bool> {
        let file = self.path(space, key, false)?;
        let mut guard = self
            .used
            .lock()
            .map_err(|_| anyhow::anyhow!("storage lock failed"))?;
        let Some(size) = regular_size(&file)? else {
            return Ok(false);
        };
        fs::remove_file(&file)?;
        *guard = guard.and_then(|n| n.checked_sub(size));
        File::open(file.parent().unwrap())?.sync_all()?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quotas_namespaces_and_immutable_replacement() -> Result<()> {
        let d = tempfile::tempdir()?;
        let fs = FileStore::new(d.path().to_owned(), Some(6));
        fs.put("alice", "a.bin", &b"abc"[..])?;
        fs::hard_link(d.path().join("alice/a.bin"), d.path().join("old"))?;
        assert!(fs.clone().put("bob", "other", &b"0000"[..]).is_err());
        fs.put("alice", "a.bin", &b"newer"[..])?;
        assert_eq!(fs::read(d.path().join("old"))?, b"abc");
        fs::remove_file(d.path().join("old"))?;
        assert!(fs.open("bob", "a.bin")?.is_none());
        assert!(fs.put("../escape", "a", &b""[..]).is_err());
        assert!(fs.open("alice", "../x").is_err());
        assert_eq!(fs.list("alice")?, ["a.bin"]);
        assert_eq!(fs.used_bytes()?, 5);
        assert!(fs.remove("alice", "a.bin")?);
        assert_eq!(fs.used_bytes()?, 0);
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn symlinks_are_rejected() -> Result<()> {
        let d = tempfile::tempdir()?;
        let s = FileStore::new(d.path().to_owned(), None);
        std::os::unix::fs::symlink(d.path(), d.path().join("bad"))?;
        assert!(s.put("bad", "x", &b"x"[..]).is_err());
        assert!(s.open("bad", "x").is_err());
        assert!(s.remove("bad", "x").is_err());
        Ok(())
    }
}
