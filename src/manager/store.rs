use super::{Manager, Record, resources};
use anyhow::{Context, Result, ensure};
use reign_package::{Description, MAX_PACKAGE, Package, hash, unpack};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub fn prepare(root: &Path) -> Result<()> {
    for dir in [
        "", "packages", "services", "staging", "logs", "cache", "backups", "work", "github",
    ] {
        let path = root.join(dir);
        ensure!(!path.is_symlink(), "服务目录不能是符号链接");
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&path)?;
    }
    Ok(())
}
pub fn safe_data_id(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
pub fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
pub fn read_package(path: &Path, keys: &[String]) -> Result<Package> {
    unpack(&read_bytes(path)?, keys)
}
pub(super) fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= MAX_PACKAGE as u64,
        "制品不是有界常规文件"
    );
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    fs::File::open(path)?
        .take((MAX_PACKAGE + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_PACKAGE, "制品超出大小限制");
    Ok(bytes)
}
pub fn check_package(root: &Path, d: &Description, keys: &[String]) -> Result<Package> {
    ensure!(is_digest(&d.digest), "摘要格式无效");
    let dir = root.join("packages").join(&d.digest);
    ensure!(!dir.is_symlink(), "制品目录无效");
    let checked = read_package(&dir.join("bundle.reign"), keys)?;
    ensure!(
        checked.info.digest == d.digest
            && serde_json::to_vec(&checked.info)? == serde_json::to_vec(d)?,
        "制品与批准记录不一致"
    );
    Ok(checked)
}
pub fn program(root: &Path, d: &Description, keys: &[String]) -> Result<PathBuf> {
    let checked = check_package(root, d, keys)?;
    let file = root.join("packages").join(&d.digest).join("server");
    if file.exists() {
        let meta = file.symlink_metadata()?;
        ensure!(
            meta.is_file()
                && meta.len() == checked.executable.len() as u64
                && hash(&fs::read(&file)?) == d.executable_sha256,
            "入口文件被修改，禁止启动"
        );
    } else {
        write_file(&file, &checked.executable, 0o500)?;
    }
    Ok(file)
}
pub fn data_path(root: &Path, record: &Record) -> Result<PathBuf> {
    ensure!(
        safe_data_id(&record.data_id) && reign_package::valid_id(record.active.id()),
        "无效的数据引用"
    );
    let parent = root.join("services").join(record.active.id());
    let data = parent.join(&record.data_id);
    ensure!(
        !parent.is_symlink() && !data.is_symlink(),
        "无效的服务数据目录"
    );
    Ok(data)
}
#[derive(Clone, Copy, Default)]
pub struct Sizes {
    pub database: u64,
    pub files: u64,
    pub other: u64,
}
impl Sizes {
    pub fn total(self) -> u64 {
        self.database + self.files + self.other
    }
}

pub fn measure(dir: &Path) -> Result<Sizes> {
    let mut totals = Sizes::default();
    walk(dir, dir, 0, &mut |p, _, is_dir| {
        if !is_dir {
            totals.other = totals
                .other
                .checked_add(p.symlink_metadata()?.len())
                .context("数据大小溢出")?;
        }
        Ok(())
    })?;
    Ok(totals)
}
fn walk(
    base: &Path,
    src: &Path,
    depth: u32,
    f: &mut impl FnMut(&Path, &Path, bool) -> Result<()>,
) -> Result<()> {
    ensure!(
        depth < 64 && src.symlink_metadata()?.is_dir(),
        "数据目录异常"
    );
    let mut entries = fs::read_dir(src)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            f(&path, path.strip_prefix(base)?, true)?;
            walk(base, &path, depth + 1, f)?;
        } else {
            ensure!(
                entry.file_type()?.is_file(),
                "数据目录只能包含普通文件和目录"
            );
            f(&path, path.strip_prefix(base)?, false)?;
        }
    }
    Ok(())
}
/// Hash a stable snapshot, framing each relative name and file length.
pub fn tree_digest(dir: &Path) -> Result<(String, u64)> {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    let mut total = 0u64;
    walk(dir, dir, 0, &mut |path, relative, is_dir| {
        let name = relative.to_str().context("备份路径必须是 UTF-8")?;
        digest.update([u8::from(is_dir)]);
        digest.update((name.len() as u64).to_be_bytes());
        digest.update(name.as_bytes());
        if is_dir {
            return Ok(());
        }
        let mut file = fs::File::open(path)?;
        let n = file.metadata()?.len();
        digest.update(n.to_be_bytes());
        ensure!(
            std::io::copy(&mut file, &mut digest)? == n,
            "备份期间文件发生变化"
        );
        total = total.checked_add(n).context("数据大小溢出")?;
        Ok(())
    })?;
    Ok((format!("{:x}", digest.finalize()), total))
}

/// Copy regular local archive files. Persistent objects live in S3.
pub fn snapshot(src: &Path, dest: &Path) -> Result<()> {
    copy_tree(src, dest, 0)
}
fn copy_tree(src: &Path, dest: &Path, depth: u32) -> Result<()> {
    ensure!(
        depth < 64 && src.symlink_metadata()?.is_dir(),
        "数据目录异常"
    );
    resources::directory(dest, true)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name();
        let path = dest.join(&name);
        if e.file_type()?.is_dir() {
            copy_tree(&e.path(), &path, depth + 1)?;
        } else {
            ensure!(e.file_type()?.is_file(), "数据目录只能包含普通文件和目录");
            ensure!(!path.try_exists()? && !path.is_symlink(), "目标文件已存在");
            fs::copy(e.path(), &path)?;
            fs::File::open(&path)?.sync_all()?;
        }
    }
    fs::File::open(dest)?.sync_all()?;
    Ok(())
}

pub fn directory_parent(dest: &Path) -> Result<()> {
    resources::directory(dest.parent().context("缺少数据目录")?, true)?;
    ensure!(
        !dest.try_exists()? && !dest.is_symlink(),
        "目标数据目录已存在"
    );
    Ok(())
}
pub fn promote(root: &Path, d: &Description, staged: &Path) -> Result<()> {
    ensure!(is_digest(&d.digest), "包摘要非法");
    let dir = root.join("packages").join(&d.digest);
    ensure!(!dir.is_symlink(), "无效的制品目录");
    fs::create_dir_all(&dir)?;
    fs::rename(staged, dir.join("bundle.reign"))?;
    fs::File::open(&dir)?.sync_all()?;
    fs::File::open(root.join("packages"))?.sync_all()?;
    Ok(())
}

impl Manager {
    // Only remove package caches with manager-generated names. Never scan user
    // data for deletion. A transaction journal owns failed snapshot directories.
    pub fn cleanup_orphans(&self) -> Result<()> {
        let keep: Vec<String> = self
            .slots
            .read()
            .unwrap()
            .values()
            .filter_map(|s| s.record.as_ref())
            .filter(|r| r.installed)
            .flat_map(|r| {
                std::iter::once(r.active.digest.clone())
                    .chain(r.previous.as_ref().map(|p| p.digest.clone()))
            })
            .collect();
        for e in fs::read_dir(self.root.join("packages"))? {
            let e = e?;
            let name = e.file_name().to_string_lossy().into_owned();
            if is_digest(&name) && e.file_type()?.is_dir() && !keep.contains(&name) {
                fs::remove_dir_all(e.path())?;
            }
        }
        for e in fs::read_dir(self.root.join("work"))? {
            let e = e?;
            let name = e.file_name();
            if name
                .to_str()
                .and_then(|s| {
                    s.strip_prefix("instance-")
                        .or_else(|| s.strip_prefix("db-"))
                })
                .is_some_and(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
                && e.file_type()?.is_dir()
            {
                fs::remove_dir_all(e.path())?;
            }
        }
        for e in fs::read_dir(self.root.join("staging"))? {
            let e = e?;
            if safe_data_id(&e.file_name().to_string_lossy()) && e.file_type()?.is_file() {
                fs::remove_file(e.path())?;
            }
        }
        Ok(())
    }
}

pub fn remove_package(root: &Path, id: &str) {
    if is_digest(id) {
        let _ = fs::remove_dir_all(root.join("packages").join(id));
    }
}

// Only entries explicitly retired in the same transaction that selects the
// active data directory, or uncommitted snapshots, may be removed.
pub async fn reap_data(db: &crate::db::Db, root: &Path) -> crate::error::Result<()> {
    let rows:Vec<(String,String)>=sqlx::query_as("SELECT service_id,data_id FROM inactive_data i WHERE
        NOT EXISTS(SELECT FROM installed s WHERE s.service_id=i.service_id AND s.record::jsonb->>'data_id'=i.data_id)")
        .fetch_all(&db.pool).await?;
    for (service, id) in rows {
        if !safe_data_id(&id) || !reign_package::valid_id(&service) {
            continue;
        }
        let parent = root.join("services").join(&service);
        if parent.is_symlink() {
            continue;
        }
        let path = parent.join(&id);
        if path.exists()
            && tokio::task::spawn_blocking(move || fs::remove_dir_all(path))
                .await?
                .is_err()
        {
            continue;
        }
        crate::postgres::retire(db, &service, &id, None).await?;
        let mut tx = db.pool.begin().await?;
        sqlx::query("DELETE FROM service_files WHERE service_id=$1 AND data_id=$2")
            .bind(&service)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM inactive_data WHERE service_id=$1 AND data_id=$2")
            .bind(service)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_point_paths_are_opaque() {
        assert!(safe_data_id(&crate::auth::secret()));
        assert!(!safe_data_id("../other"));
        assert!(!safe_data_id(&".".repeat(43)));
    }
    #[cfg(unix)]
    #[test]
    fn snapshot_does_not_follow_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src = temp.path().join("src");
        fs::create_dir(&src)?;
        let outside = temp.path().join("outside");
        fs::write(&outside, "private")?;
        std::os::unix::fs::symlink(outside, src.join("link"))?;
        let dest = temp.path().join("dest");
        assert!(snapshot(&src, &dest).is_err());
        assert!(!dest.join("link").exists());
        Ok(())
    }
}
