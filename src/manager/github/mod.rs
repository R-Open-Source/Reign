// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! One signed, non-executable package per supported service and host platform.
//! Discovery never approves an installation, runs a program or changes a grant.
mod releases;
use super::store;
use crate::{Shared, config::Config};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use reign_package::{Description, Entry};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::RwLock,
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone)]
struct Source {
    repo: String,
    id: String,
    keys: Vec<String>,
}

// A release may not authorize its own signing key, even via publisher.pub.
// Built-ins are keyed per service. Other repositories can only use keys the
// operator has already trusted for manual import.
const OFFICIAL: [(&str, &str); 3] = [
    ("Rift", "CIGurJn9Rw092VnxgluWE8_bPSUmwo1N7UKA8LaxySI"),
    ("Rime", "LbJTVI0KrXA-8andsTTRv1SEl88T_n5j09bBAjDYIGk"),
    ("Remote", "LbJTVI0KrXA-8andsTTRv1SEl88T_n5j09bBAjDYIGk"),
];

fn builtins() -> Vec<Source> {
    OFFICIAL
        .iter()
        .map(|(repo, key)| Source {
            repo: repo.to_string(),
            id: repo.to_ascii_lowercase(),
            keys: vec![key.to_string()],
        })
        .collect()
}

const PERIOD: Duration = Duration::from_secs(6 * 3600);
const RETRY: Duration = Duration::from_secs(30 * 60);
const MANUAL_INTERVAL: Duration = Duration::from_secs(15 * 60);
const CACHE_TTL: i64 = 7 * 86400;
// Bound anonymous API usage. Keep the previous results for repositories
// outside the current batch until their next check or cache expiry.
const EXTRA_BATCH: usize = 8;

impl Source {
    fn path(&self, root: &Path) -> PathBuf {
        root.join("github")
            .join(format!("{}-{}.reign", self.id, reign_package::platform()))
    }

    fn verify(&self, raw: &[u8]) -> Result<Description> {
        let info = reign_package::unpack(raw, &self.keys)?.info;
        ensure!(
            info.id() == self.id
                && info.manifest.app_id == self.id
                && info.platform == reign_package::platform()
                && info.manifest.manifest_version == 3,
            "服务包与 GitHub 源不匹配"
        );
        Ok(info)
    }
}

// Recheck an already approved installation when starting or restoring it,
// including when automatic discovery has since been switched off. These
// restricted keys are never added to the manual upload or mirror key list.
pub fn installed_keys(cfg: &Config, d: &Description) -> Vec<String> {
    if let Some((_, key)) = OFFICIAL.iter().find(|(repo, key)| {
        repo.eq_ignore_ascii_case(d.id()) && d.id() == d.manifest.app_id && *key == d.publisher
    }) {
        return vec![key.to_string()];
    }
    cfg.publishers.clone()
}

#[derive(Clone)]
pub struct Item {
    pub info: Description,
    checked: i64,
    source: Source,
}

impl Item {
    fn fresh(&self) -> bool {
        (0..CACHE_TTL).contains(&(Utc::now().timestamp() - self.checked))
    }

    pub fn releases_url(&self) -> String {
        format!(
            "https://github.com/R-Open-Source/{}/releases",
            self.source.repo
        )
    }

    pub fn entry(&self) -> Entry {
        let d = &self.info;
        Entry {
            id: d.id().to_owned(),
            name: d.manifest.name.clone(),
            release: d.manifest.release.clone(),
            platform: d.platform.clone(),
            file: String::new(),
            sha256: d.digest.clone(),
            length: d.package_bytes,
        }
    }
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub items: BTreeMap<String, Item>,
    pub errors: BTreeMap<String, &'static str>,
    pub checking: bool,
    pub checked: Option<i64>,
    next: Option<Instant>,
    last_manual: Option<Instant>,
    cursor: usize,
}

#[derive(Default)]
pub struct Discovery(RwLock<Snapshot>);

impl Discovery {
    pub fn snapshot(&self) -> Snapshot {
        let mut view = self.0.read().unwrap().clone();
        view.items.retain(|_, item| item.fresh());
        view
    }

    pub async fn package(&self, root: &Path, digest: &str) -> Result<(Description, Vec<u8>)> {
        let item = self
            .snapshot()
            .items
            .into_values()
            .find(|item| item.info.digest == digest)
            .context("请重新检查 GitHub 版本")?;
        let path = item.source.path(root);
        tokio::task::spawn_blocking(move || {
            let raw = store::read_bytes(&path)?;
            let info = item.source.verify(&raw)?;
            ensure!(
                info.digest == item.info.digest,
                "服务包已经变化，请重新预览"
            );
            Ok((info, raw))
        })
        .await?
    }
}

/// Called from the supervisor and the CSRF-checked admin endpoint. Serialize
/// scans and limit manual requests independently of automatic retries.
pub fn schedule(app: &Shared, manual: bool) -> bool {
    let mut state = app.managed.github.0.write().unwrap();
    if state.checking {
        return true;
    }
    if manual {
        if state
            .last_manual
            .is_some_and(|at| at.elapsed() < MANUAL_INTERVAL)
        {
            return false;
        }
        state.last_manual = Some(Instant::now());
    } else if state.next.is_some_and(|at| at > Instant::now()) {
        return false;
    }
    let first = state.checked.is_none();
    state.checking = true;
    let app = app.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = app.shutdown.cancelled() => (),
            _ = scan(&app,first) => (),
        }
    });
    true
}

async fn scan(app: &Shared, first: bool) {
    let root = &app.managed.root;
    let state = &app.managed.github.0;
    let mut sources = builtins();
    if first {
        load_cache(state, root, &sources).await;
    }
    let client = releases::client(app.cfg.github_proxy.as_ref());
    let mut discovery_failed = false;
    if let Ok(client) = &client
        && !app.cfg.publishers.is_empty()
    {
        match releases::additional(client, &app.cfg.publishers).await {
            Ok(extra) => {
                if first {
                    load_cache(state, root, &extra).await;
                }
                sources.extend(extra);
            }
            Err(_) => discovery_failed = true,
        }
    }
    {
        let mut status = state.write().unwrap();
        status.errors.clear();
        if discovery_failed {
            status
                .errors
                .insert("R-Open-Source".to_owned(), "无法检查其他公开仓库");
        } else if client.is_ok() {
            status
                .items
                .retain(|id, _| sources.iter().any(|s| s.id == *id));
        }
        let extra = &mut sources[OFFICIAL.len()..];
        let n = extra.len();
        if n > EXTRA_BATCH {
            extra.rotate_left(status.cursor % n);
            status.cursor = (status.cursor + EXTRA_BATCH) % n;
            sources.truncate(OFFICIAL.len() + EXTRA_BATCH);
        }
    }
    for source in sources {
        let previous = state.read().unwrap().items.get(&source.id).cloned();
        let result = match &client {
            Ok(client) => check(client, source.clone(), source.path(root), previous).await,
            Err(_) => Err("无法建立 GitHub 连接"),
        };
        let mut status = state.write().unwrap();
        match result {
            Ok(Some(item)) => {
                status.items.insert(source.id, item);
            }
            Ok(None) => {
                status.items.remove(&source.id);
            }
            Err(reason) => {
                // Avoid printing request URLs, CDN credentials or proxy details.
                eprintln!("GitHub 服务目录 · {} · {reason}", source.repo);
                status.errors.insert(source.repo, reason);
            }
        }
    }
    let mut status = state.write().unwrap();
    status.checking = false;
    status.checked = Some(Utc::now().timestamp());
    status.next = Some(
        Instant::now()
            + if status.errors.is_empty() {
                PERIOD
            } else {
                RETRY
            },
    );
    eprintln!(
        "GitHub 服务目录已检查 · {} 个已验签服务 · {} 个异常",
        status.items.values().filter(|i| i.fresh()).count(),
        status.errors.len()
    );
}

async fn load_cache(state: &RwLock<Snapshot>, root: &Path, sources: &[Source]) {
    for source in sources {
        let path = source.path(root);
        let owner = source.clone();
        if let Ok(Ok(item)) = tokio::task::spawn_blocking(move || cached(owner, &path)).await {
            state.write().unwrap().items.insert(source.id.clone(), item);
        }
    }
}

fn cached(source: Source, path: &Path) -> Result<Item> {
    let raw = store::read_bytes(path)?;
    let info = source.verify(&raw)?;
    let checked = path
        .symlink_metadata()?
        .modified()?
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs() as i64;
    Ok(Item {
        info,
        checked,
        source,
    })
}

async fn check(
    client: &reqwest::Client,
    source: Source,
    path: PathBuf,
    previous: Option<Item>,
) -> Result<Option<Item>, &'static str> {
    let Some(pick) = releases::latest(client, &source)
        .await
        .map_err(|_| "无法读取版本列表")?
    else {
        // A successful response with no matching bundle withdraws it. Do
        // not resurrect that cache after a later restart without a network.
        if previous.is_some()
            && let Err(e) = tokio::fs::remove_file(path).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err("无法清理已撤下的服务包");
        }
        return Ok(None);
    };
    if let Some(mut old) = previous {
        let version = &old.info.manifest.release;
        if pick.version < *version || (pick.version == *version && pick.digest != old.info.digest) {
            return Err("版本回退或同版本摘要变化");
        }
        if pick.digest == old.info.digest {
            if pick.size != old.info.package_bytes || pick.version != *version {
                return Err("附件声明与已验证的包不匹配");
            }
            let cached_file = path.clone();
            let digest = pick.digest.clone();
            let valid = tokio::task::spawn_blocking(move || -> Result<()> {
                ensure!(
                    reign_package::hash(&store::read_bytes(&cached_file)?) == digest,
                    "缓存损坏"
                );
                fs::File::open(cached_file)?.set_modified(SystemTime::now())?;
                Ok(())
            })
            .await;
            if matches!(valid, Ok(Ok(()))) {
                old.checked = Utc::now().timestamp();
                return Ok(Some(old));
            }
        }
    }
    let raw = releases::download(client, &source, &pick)
        .await
        .map_err(|_| "下载或摘要校验失败")?;
    let item = tokio::task::spawn_blocking(move || -> Result<Item> {
        let info = source.verify(&raw)?;
        ensure!(
            info.digest == pick.digest && info.manifest.release == pick.version,
            "包内版本与 GitHub 标签不符"
        );
        let parent = path.parent().context("缓存目录不存在")?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(&raw)?;
        temp.as_file().sync_all()?;
        temp.persist(&path)?;
        fs::File::open(parent)?.sync_all()?;
        Ok(Item {
            info,
            source,
            checked: Utc::now().timestamp(),
        })
    })
    .await
    .map_err(|_| "验签任务中断")?
    .map_err(|_| "签名、版本、平台或缓存检查失败")?;
    Ok(Some(item))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::{rand::SystemRandom, signature::Ed25519KeyPair};

    #[tokio::test]
    async fn preview_rechecks_scope_bytes_and_expiry() -> Result<()> {
        let root = tempfile::tempdir()?;
        store::prepare(root.path())?;
        let pkcs = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let signer = Ed25519KeyPair::from_pkcs8(pkcs.as_ref()).unwrap();
        let src = Source {
            repo: "Relay-Lab".into(),
            id: "relay-lab".into(),
            keys: vec![reign_package::public(&signer)],
        };
        let binary = fs::read(std::env::current_exe()?)?;
        let raw = reign_package::pack(
            &signer,
            &reign_package::platform(),
            include_bytes!("../../../examples/relay-lab/service.toml"),
            include_bytes!("../../../examples/relay-lab/clients.toml"),
            &binary,
        )?;
        let digest = reign_package::hash(&raw);
        let file = src.path(root.path());
        fs::write(&file, &raw)?;
        let other = Source {
            id: "other".into(),
            ..src.clone()
        };
        assert!(other.verify(&raw).is_err());
        assert!(builtins()[0].verify(&raw).is_err());
        let cache = Discovery::default();
        let item = cached(src, &file)?;
        cache
            .0
            .write()
            .unwrap()
            .items
            .insert(item.source.id.clone(), item);
        assert!(cache.package(root.path(), "bogus").await.is_err());
        let (info, _) = cache.package(root.path(), &digest).await?;
        assert_eq!(info.id(), "relay-lab");
        fs::write(&file, b"invalid")?;
        assert!(cache.package(root.path(), &digest).await.is_err());
        cache
            .0
            .write()
            .unwrap()
            .items
            .get_mut("relay-lab")
            .unwrap()
            .checked -= CACHE_TTL;
        assert!(cache.snapshot().items.is_empty());
        Ok(())
    }
}
