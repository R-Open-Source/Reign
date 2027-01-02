// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Service metadata lives in PostgreSQL. Child handles, leases and approvals live only
//! for one supervisor lifetime. A staged binary never becomes a route by itself.
pub(crate) mod backup;
pub mod catalog;
pub(crate) mod github;
mod lifecycle;
mod process;
pub(crate) mod resources;
pub(crate) mod store;

use crate::{App, auth::Identity, config::Config, db::Db};
use anyhow::{Context, Result, ensure};
pub use lifecycle::Action;
pub use process::Live;
use reign_package::{Client, Description};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::{Arc, RwLock, atomic::Ordering},
    time::Instant,
};
use tokio::sync::{Mutex, Semaphore};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub active: Description,
    pub previous: Option<Description>,
    pub enabled: bool,
    pub installed: bool,
    pub generation: u64,
    pub data_id: String,
    #[serde(default)]
    pub settings: resources::Settings,
    pub highest: semver::Version,
    pub highest_digest: String,
    pub client_ids: std::collections::BTreeSet<String>,
}

#[derive(Default)]
struct Slot {
    record: Option<Record>,
    live: Option<Arc<Live>>,
    task: Option<String>,
    error: Option<String>,
    failures: u8,
    retry: Option<Instant>,
    started: Option<Instant>,
    waiting: bool,
    cancel: route::CancellationToken,
}
// A process that registers then exits immediately is also a failure. Only a
// sustained healthy period resets the automatic restart budget.
impl Slot {
    fn failure(&mut self, now: Instant) {
        self.started = None;
        self.failures = self.failures.saturating_add(1);
        self.retry = Some(now + std::time::Duration::from_secs(1 << self.failures.min(6)));
        if self.failures >= 5 {
            self.error = Some("连续启动失败，已暂停自动恢复。请检查后手动启动。".into());
        }
    }

    fn should_restart(&mut self, now: Instant) -> bool {
        if self.task.is_some()
            || !self
                .record
                .as_ref()
                .is_some_and(|r| r.installed && r.enabled)
        {
            return false;
        }
        if self.live.as_ref().is_some_and(|l| l.ready()) {
            if self
                .started
                .is_some_and(|start| now.duration_since(start).as_secs() >= 60)
            {
                self.failures = 0;
                self.retry = None;
            }
            return false;
        }
        if self.started.is_some() {
            self.failure(now);
        }
        self.failures < 5 && self.retry.is_none_or(|when| when <= now)
    }
}

pub struct Running {
    pub live: Arc<Live>,
    pub record: Record,
}
impl Drop for Running {
    fn drop(&mut self) {
        self.live.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
pub struct View {
    pub record: Option<Record>,
    pub online: bool,
    pub active: usize,
    pub task: Option<String>,
    pub error: Option<String>,
    pub waiting: bool,
}

pub struct Manager {
    pub(crate) root: PathBuf,
    pub(crate) key: resources::Key,
    slots: RwLock<BTreeMap<String, Slot>>,
    pub staged: Mutex<HashMap<String, catalog::Staged>>,
    pub catalog: RwLock<Option<reign_package::Catalog>>,
    pub github: github::Discovery,
    pub transfer: Semaphore,
    pub jobs: Arc<Semaphore>,
}
impl Manager {
    pub async fn load(cfg: &Config, db: &Db) -> Result<Self> {
        let root = cfg.data_dir();
        store::prepare(&root)?;
        let root = root.canonicalize()?;
        let records: Vec<(String, String)> =
            sqlx::query_as("SELECT service_id,record FROM installed")
                .fetch_all(&db.pool)
                .await?;
        let bytes: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT signed FROM service_catalog WHERE id=1")
                .fetch_optional(&db.pool)
                .await?;
        let key_in_use: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM service_backups) OR EXISTS(SELECT FROM reign_storage)",
        )
        .fetch_one(&db.pool)
        .await?;
        let catalog =
            bytes.and_then(|bytes| reign_package::Catalog::decode(&bytes, &cfg.publishers).ok());
        let mut slots = BTreeMap::new();
        for (id, json) in records {
            let record: Record = serde_json::from_str(&json).context("受管服务记录无效")?;
            ensure!(
                !record.installed || record.active.manifest.manifest_version == 3,
                "旧服务必须先离线迁移并安装 v3 包"
            );
            ensure!(
                id == record.active.id()
                    && reign_package::valid_id(&id)
                    && store::safe_data_id(&record.data_id),
                "服务记录损坏"
            );
            ensure!(
                !cfg.clients
                    .iter()
                    .any(|c| record.client_ids.contains(&c.id)),
                "静态与受管客户端冲突"
            );
            slots.insert(
                id,
                Slot {
                    record: Some(record),
                    ..Slot::default()
                },
            );
        }
        let required = key_in_use
            || slots.values().any(|slot| {
                slot.record.as_ref().is_some_and(|r| {
                    r.active.manifest.manifest_version == 3 && r.active.manifest.schema().is_some()
                })
            })
            || slots
                .values()
                .any(|slot| slot.record.as_ref().is_some_and(|r| !r.settings.is_empty()));
        let key = if required {
            resources::Key::existing(&root).context("已有配置或备份，必须恢复原配置密钥")?
        } else {
            resources::Key::load(&root)?
        };
        let manager = Self {
            key,
            root,
            slots: RwLock::new(slots),
            staged: Mutex::default(),
            catalog: RwLock::new(catalog),
            github: github::Discovery::default(),
            transfer: Semaphore::new(1),
            jobs: Arc::new(Semaphore::new(4)),
        };
        manager.cleanup_orphans()?;
        backup::reap(db, &manager.root)
            .await
            .map_err(crate::cli_error)?;
        store::reap_data(db, &manager.root)
            .await
            .map_err(crate::cli_error)?;
        Ok(manager)
    }
    pub fn views(&self) -> BTreeMap<String, View> {
        self.slots
            .read()
            .unwrap()
            .iter()
            .map(|(id, s)| {
                (
                    id.clone(),
                    View {
                        record: s.record.clone(),
                        online: s.live.as_ref().is_some_and(|l| l.ready()),
                        active: s
                            .live
                            .as_ref()
                            .map_or(0, |l| l.active.load(Ordering::SeqCst)),
                        task: s.task.clone(),
                        error: s.error.clone(),
                        waiting: s.waiting,
                    },
                )
            })
            .collect()
    }
    pub fn reserved(&self, id: &str) -> bool {
        self.slots
            .read()
            .unwrap()
            .get(id)
            .is_some_and(|s| s.task.is_some() || s.record.is_some())
    }
    pub fn acquire(&self, id: &str) -> route::Result<Running> {
        let slots = self.slots.read().unwrap();
        let slot = slots.get(id).ok_or(route::Code::NotFound)?;
        let record = slot
            .record
            .as_ref()
            .filter(|r| r.installed && r.enabled)
            .ok_or(route::Code::NotFound)?;
        let live = slot
            .live
            .as_ref()
            .filter(|l| l.ready())
            .ok_or(route::Code::Unavailable)?;
        live.active.fetch_add(1, Ordering::SeqCst);
        Ok(Running {
            live: live.clone(),
            record: record.clone(),
        })
    }

    fn descriptors(&self) -> Vec<Description> {
        self.slots
            .read()
            .unwrap()
            .values()
            .filter_map(|s| {
                let r = s.record.as_ref()?;
                (r.installed && r.enabled && s.live.as_ref().is_some_and(|l| l.ready()))
                    .then(|| r.active.clone())
            })
            .collect()
    }
    pub fn scopes(&self) -> Vec<String> {
        self.descriptors()
            .iter()
            .flat_map(|d| {
                d.manifest
                    .capabilities
                    .iter()
                    .map(move |c| format!("{}:{}", d.id(), c.id))
            })
            .collect()
    }
    pub fn permission(&self, scope: &str) -> Option<String> {
        let (id, local) = scope.split_once(':')?;
        let slots = self.slots.read().unwrap();
        let d = &slots.get(id)?.record.as_ref()?.active;
        let label = &d
            .manifest
            .capabilities
            .iter()
            .find(|c| c.id == local)?
            .label;
        Some(format!("{} · {}", d.manifest.name, label))
    }
    pub fn available(&self, user: &Identity) -> Vec<Value> {
        self.slots
            .read()
            .unwrap()
            .values()
            .filter_map(|slot| {
                let record = slot.record.as_ref()?;
                let d = &record.active;
                if !record.installed
                    || !record.enabled
                    || !slot.live.as_ref()?.ready()
                    || !d.clients.iter().any(|c| c.id == user.client_id)
                {
                    return None;
                }
                let ops: Vec<_> = d
                    .manifest
                    .operations
                    .iter()
                    .filter(|o| user.granted(&o.scope))
                    .map(|o| &o.name)
                    .collect();
                (!ops.is_empty()).then(|| {
                    json!({
                        "service_id": d.id(), "api_major": d.manifest.api_major,
                        "generation": record.generation, "status": "ready", "operations": ops
                    })
                })
            })
            .collect()
    }
    pub fn validate(&self, app: &App, d: &Description) -> Result<()> {
        ensure!(
            d.platform == reign_package::platform(),
            "服务包与当前操作系统或 CPU 架构不匹配"
        );
        ensure!(
            !cfg!(target_env = "musl") || !d.requires_loader,
            "当前运行环境需要静态链接的服务程序"
        );
        ensure!(
            d.manifest.min_reign <= semver::Version::parse(env!("CARGO_PKG_VERSION"))?,
            "服务需要更新版本的 Reign"
        );
        ensure!(
            !app.registry().contains_key(d.id()),
            "ID 已被 Wasm 模块占用"
        );
        if d.manifest.file_policy().files {
            app.objects.require_bucket()?;
        }
        for c in &d.clients {
            ensure!(
                !app.cfg.clients.iter().any(|v| v.id == c.id),
                "客户端 ID 与静态配置冲突"
            );
        }
        for (id, s) in self.slots.read().unwrap().iter() {
            let Some(r) = &s.record else { continue };
            if d.id() == id {
                ensure!(
                    d.publisher == r.active.publisher
                        && d.manifest.app_id == r.active.manifest.app_id,
                    "拒绝更换原服务的发布者或归属"
                );
                ensure!(
                    d.manifest.release >= r.highest,
                    "拒绝通过安装历史包降级，请用回滚操作"
                );
                if r.installed {
                    ensure!(
                        d.manifest.release > r.active.manifest.release,
                        "已安装相同或更高版本"
                    );
                }
                if d.manifest.release == r.highest {
                    ensure!(r.highest_digest == d.digest, "相同版本摘要发生变化");
                }
                let previous = &r.active.manifest;
                ensure!(
                    d.manifest.manifest_version >= previous.manifest_version,
                    "不能退回旧接入规范"
                );
                ensure!(
                    if previous.manifest_version < 3 {
                        previous.schema().is_none() || d.manifest.schema().is_some()
                    } else {
                        d.manifest.schema() >= previous.schema()
                    },
                    "禁止丢弃数据库或降低结构版本"
                );
                ensure!(
                    !previous.file_policy().files || d.manifest.file_policy().files,
                    "禁止静默丢弃已有文件存储"
                );
                let old = r.active.manifest.data_version;
                ensure!(
                    old == d.manifest.data_version || d.manifest.migrate_from.contains(&old),
                    "该版本不支持现有数据格式"
                );
            } else {
                ensure!(
                    !d.clients.iter().any(|new| r.client_ids.contains(&new.id)),
                    "客户端已归属其他服务"
                );
            }
        }
        Ok(())
    }
}

impl App {
    pub fn client(&self, id: &str) -> Option<Client> {
        self.cfg
            .clients
            .iter()
            .find(|c| c.id == id)
            .cloned()
            .or_else(|| {
                self.managed
                    .descriptors()
                    .into_iter()
                    .flat_map(|d| d.clients)
                    .find(|c| c.id == id)
            })
    }
}
