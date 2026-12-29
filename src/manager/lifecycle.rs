// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::{Live, Manager, Record, catalog::Staged, store};
use crate::{
    Shared,
    auth::{Session, secret},
    error::{Error, Result},
};
use anyhow::{Context, ensure};
use rusqlite::params;
use std::{
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use tokio::time::sleep;

pub enum Action {
    Install(Box<Staged>),
    Start,
    Stop,
    Rollback,
    Uninstall,
    Recover,
}
impl Action {
    fn label(&self) -> &'static str {
        match self {
            Self::Install(_) => "安装版本",
            Self::Start => "启用",
            Self::Stop => "停用",
            Self::Rollback => "回滚",
            Self::Uninstall => "卸载",
            Self::Recover => "恢复进程",
        }
    }
}
fn transition(old: Option<&Record>, action: &Action) -> anyhow::Result<Record> {
    let installed = || old.filter(|r| r.installed).cloned().context("服务尚未安装");
    if let Action::Install(staged) = action {
        let info = staged.info.clone();
        return Ok(Record {
            installed: true,
            enabled: true,
            generation: old.map_or(1, |r| r.generation + 1),
            highest: info.manifest.release.clone(),
            highest_digest: info.digest.clone(),
            client_ids: old
                .into_iter()
                .flat_map(|r| r.client_ids.iter().cloned())
                .chain(info.clients.iter().map(|c| c.id.clone()))
                .collect(),
            active: info,
            previous: old.filter(|r| r.installed).map(|r| r.active.clone()),
            data_id: secret(),
        });
    }
    let mut record = installed()?;
    record.generation += 1;
    match action {
        Action::Start => record.enabled = true,
        Action::Stop => record.enabled = false,
        Action::Uninstall => {
            ensure!(!record.enabled, "请先停用服务");
            record.installed = false;
            record.enabled = false;
            record.previous = None;
        }
        Action::Rollback => {
            let previous = record.previous.take().context("没有上一版")?;
            ensure!(
                previous.manifest.data_version == record.active.manifest.data_version,
                "数据格式不同，不能自动回滚"
            );
            record.active = previous;
            record.enabled = true;
            record.data_id = secret();
        }
        Action::Recover => {
            ensure!(record.enabled, "已停用");
            record.generation -= 1;
        }
        _ => unreachable!(),
    }
    Ok(record)
}

fn actor(admin: &Option<Session>) -> String {
    admin
        .as_ref()
        .map_or_else(|| "Reign".to_owned(), |s| s.user.username.clone())
}
pub async fn recheck(app: &Shared, admin: &Option<Session>) -> Result<()> {
    if app.shutdown.is_cancelled() {
        return Err(Error::bad("正在退出"));
    }
    if let Some(session) = admin.clone() {
        if !session.user.admin {
            return Err(Error::forbidden());
        }
        app.db.run(move |db| session.check(db)).await?;
    }
    Ok(())
}

impl Manager {
    pub fn schedule(
        app: &Shared,
        id: String,
        action: Action,
        admin: Option<Session>,
        idle: bool,
        generation: u64,
    ) -> Result<()> {
        if !reign_package::valid_id(&id) || admin.is_none() != matches!(action, Action::Recover) {
            return Err(Error::forbidden());
        }
        let permit = app
            .managed
            .jobs
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::bad("后台任务繁忙，请稍后重试。"))?;
        let (old, next, cancel) = {
            let mut slots = app.managed.slots.write().unwrap();
            if !slots.contains_key(&id) && !matches!(action, Action::Install(_)) {
                return Err(Error::bad("服务未安装。"));
            }
            let slot = slots.entry(id.clone()).or_default();
            if slot.task.is_some() {
                return Err(Error::bad("该服务已有正在执行的任务。"));
            }
            if slot.record.as_ref().map_or(0, |r| r.generation) != generation {
                return Err(Error::bad("服务版本已变化，请刷新页面。"));
            }
            if matches!(action, Action::Start) && slot.live.as_ref().is_some_and(|l| l.ready()) {
                return Err(Error::bad("服务已经运行。"));
            }
            let next = transition(slot.record.as_ref(), &action)
                .map_err(|_| Error::bad("服务状态或数据版本不允许该操作。"))?;
            if next.active.id() != id {
                return Err(Error::forbidden());
            }
            slot.task = Some(if idle { "等待空闲" } else { action.label() }.into());
            slot.waiting = idle;
            slot.error = None;
            slot.cancel = route::CancellationToken::new();
            (slot.record.clone(), next, slot.cancel.clone())
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let started = Instant::now();
            let result = change(&app, &action, &admin, old.as_ref(), &next, idle, &cancel).await;
            if let Action::Install(staged) = &action {
                let _ = std::fs::remove_file(&staged.path);
            }
            let outcome = match result {
                Ok(()) => format!("已完成 · {}", next.active.manifest.release),
                Err(e) => {
                    let detail = crate::cli_error(e);
                    eprintln!("服务 {id} 变更失败 {detail:#}");
                    let recovery = matches!(action, Action::Recover);
                    let failed = {
                        let mut slots = app.managed.slots.write().unwrap();
                        let slot = slots.get_mut(&id).unwrap();
                        match slot.live.take() {
                            Some(live) if live.ready() => {
                                slot.live = Some(live);
                                None
                            }
                            live => live,
                        }
                    };
                    if let Some(live) = failed {
                        let _ = live.stop().await;
                    }
                    let stopped = app.managed.slots.read().unwrap()[&id].live.is_none();
                    let mut restored = false;
                    if !recovery
                        && stopped
                        && !app.shutdown.is_cancelled()
                        && let Some(prev) = old.as_ref().filter(|r| r.installed && r.enabled)
                    {
                        app.managed.phase(&id, "恢复旧版本");
                        if let Ok(live) = Live::start(&app, prev).await {
                            let mut slots = app.managed.slots.write().unwrap();
                            let slot = slots.get_mut(&id).unwrap();
                            slot.live = Some(live);
                            slot.started = Some(Instant::now());
                            restored = true;
                        }
                    }
                    let message = if cancel.is_cancelled() {
                        "已取消等待"
                    } else if restored {
                        "新版本未就绪，已恢复原版本"
                    } else if !stopped {
                        "未切换版本，原服务继续运行"
                    } else {
                        "服务未就绪，请检查签名、启动和数据兼容性"
                    };
                    let mut slots = app.managed.slots.write().unwrap();
                    let slot = slots.get_mut(&id).unwrap();
                    if !cancel.is_cancelled() {
                        slot.error = Some(message.to_owned());
                    }
                    if stopped && !restored {
                        slot.failure(Instant::now());
                    }
                    format!("{message} · {}", next.active.manifest.release)
                }
            };
            let by = actor(&admin);
            let service = id.clone();
            let label = action.label();
            let digest = next.active.digest.clone();
            let elapsed = started.elapsed().as_millis() as i64;
            if let Err(error) = app.db.write(move |tx| {
                tx.execute(
                    "INSERT INTO service_events(actor,service_id,action,result,package_digest,elapsed_ms)
                     VALUES(?1,?2,?3,?4,?5,?6)",
                    params![by, service, label, outcome, digest, elapsed],
                )?;
                tx.execute("DELETE FROM service_events WHERE id <= (SELECT max(id)-1000 FROM service_events)", [])?;
                Ok(())
            }).await {
                eprintln!("写入服务操作记录失败 {}", crate::cli_error(error));
            }
            let mut slots = app.managed.slots.write().unwrap();
            let slot = slots.get_mut(&id).unwrap();
            slot.task = None;
            slot.waiting = false;
        });
        Ok(())
    }
    fn phase(&self, id: &str, msg: &str) {
        let mut slots = self.slots.write().unwrap();
        let slot = slots.get_mut(id).unwrap();
        slot.task = Some(msg.into());
        slot.waiting = false;
    }
    pub fn cancel_wait(&self, id: &str, generation: u64) -> Result<()> {
        let slots = self.slots.read().unwrap();
        let slot = slots
            .get(id)
            .filter(|s| {
                s.waiting
                    && s.record
                        .as_ref()
                        .is_some_and(|r| r.generation == generation)
            })
            .ok_or(Error::bad("当前没有等待任务。"))?;
        slot.cancel.cancel();
        Ok(())
    }
    pub async fn supervise(app: Shared) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {_=app.shutdown.cancelled()=>break,_=tick.tick()=>{}}
            let restart: Vec<_> = {
                let mut slots = app.managed.slots.write().unwrap();
                let now = Instant::now();
                slots
                    .iter_mut()
                    .filter_map(|(id, s)| {
                        if !s.should_restart(now) {
                            return None;
                        }
                        Some((id.clone(), s.record.as_ref()?.generation))
                    })
                    .collect()
            };
            for (id, generation) in restart {
                let _ = Self::schedule(&app, id, Action::Recover, None, false, generation);
            }
            app.managed.staged.lock().await.retain(|_, s| {
                if s.expires > Instant::now() {
                    true
                } else {
                    let _ = std::fs::remove_file(&s.path);
                    false
                }
            });
        }
        let _all = app.managed.jobs.acquire_many(4).await;
        let live: Vec<_> = app
            .managed
            .slots
            .write()
            .unwrap()
            .values_mut()
            .filter_map(|s| s.live.take())
            .collect();
        let mut tasks = tokio::task::JoinSet::new();
        for l in live {
            tasks.spawn(async move {
                let _ = l.stop().await;
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

async fn change(
    app: &Shared,
    action: &Action,
    admin: &Option<Session>,
    old: Option<&Record>,
    next: &Record,
    idle: bool,
    cancel: &route::CancellationToken,
) -> Result<()> {
    let manager = &app.managed;
    let id = next.active.id();
    // Reserve the service only when idle. The same lock protects admission
    // counters and removal, so a new OPEN cannot race the final check.
    let (previous, _serial) = loop {
        if cancel.is_cancelled() {
            return Err(Error::bad("已取消等待"));
        }
        recheck(app, admin).await?;
        let serial = app
            .reload_slot
            .acquire()
            .await
            .map_err(|_| Error::bad("服务正在停止"))?;
        if let Action::Install(staged) = action {
            manager.validate(app, &staged.info)?;
        }
        let removed = {
            let mut slots = manager.slots.write().unwrap();
            let slot = slots.get_mut(id).unwrap();
            if idle
                && slot
                    .live
                    .as_ref()
                    .is_some_and(|l| l.active.load(Ordering::SeqCst) > 0)
            {
                None
            } else {
                if cancel.is_cancelled() {
                    return Err(Error::bad("已取消等待"));
                }
                slot.waiting = false;
                Some(slot.live.take())
            }
        };
        if let Some(old) = removed {
            break (old, serial);
        }
        drop(serial);
        sleep(Duration::from_millis(400)).await;
    };
    // Retire failed snapshots before another change can start preparing data.
    let result = apply_change(app, action, admin, old, next, previous).await;
    if result.is_err()
        && matches!(action, Action::Install(_))
        && !old.is_some_and(|r| {
            r.installed
                && (r.active.digest == next.active.digest
                    || r.previous
                        .as_ref()
                        .is_some_and(|d| d.digest == next.active.digest))
        })
    {
        store::remove_package(&manager.root, &next.active.digest);
    }
    if let Err(e) = store::reap_data(&app.db, &manager.root).await {
        eprintln!("恢复点清理失败 {}", crate::cli_error(e));
    }
    result
}

async fn apply_change(
    app: &Shared,
    action: &Action,
    admin: &Option<Session>,
    old: Option<&Record>,
    next: &Record,
    previous: Option<std::sync::Arc<Live>>,
) -> Result<()> {
    let manager = &app.managed;
    let id = next.active.id();
    if let Some(live) = previous {
        manager.phase(id, "停止旧实例");
        live.stop().await?;
    }
    recheck(app, admin).await?;
    if let Action::Install(staged) = action {
        manager.phase(id, "校验制品");
        store::promote(&manager.root, &next.active, &staged.path)?;
    }
    let replacing = matches!(action, Action::Install(_) | Action::Rollback);
    if replacing {
        manager.phase(id, "创建数据恢复点");
        let root = manager.root.clone();
        let before = old.cloned();
        let after = next.clone();
        let name = id.to_owned();
        let data = next.data_id.clone();
        app.db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO inactive_data VALUES(?1,?2)",
                    params![name, data],
                )?;
                Ok(())
            })
            .await?;
        tokio::task::spawn_blocking(move || store::stage_data(&root, before.as_ref(), &after))
            .await??;
    }
    recheck(app, admin).await?;
    let live = if next.enabled {
        manager.phase(id, "注册与健康检查");
        Some(Live::start(app, next).await?)
    } else {
        None
    };
    let committed = commit(app, admin, old, next).await;
    if let Err(e) = committed {
        if let Some(live) = live {
            let _ = live.stop().await;
        }
        return Err(e);
    }
    {
        let mut slots = manager.slots.write().unwrap();
        let slot = slots.get_mut(id).unwrap();
        slot.record = Some(next.clone());
        slot.live = live;
        slot.error = None;
        slot.retry = None;
        slot.started = next.enabled.then(Instant::now);
        if !matches!(action, Action::Recover) {
            slot.failures = 0;
        }
    }
    if let Some(prev) = old {
        for digest in
            std::iter::once(&prev.active.digest).chain(prev.previous.as_ref().map(|p| &p.digest))
        {
            if !next.installed
                || (*digest != next.active.digest
                    && next.previous.as_ref().is_none_or(|d| d.digest != *digest))
            {
                store::remove_package(&manager.root, digest);
            }
        }
    }
    Ok(())
}

async fn commit(
    app: &Shared,
    admin: &Option<Session>,
    old: Option<&Record>,
    next: &Record,
) -> Result<()> {
    let json = serde_json::to_string(next).context("安装记录序列化失败")?;
    let next = next.clone();
    let old = old.cloned();
    let admin = admin.clone();
    app.db
        .write(move |tx| {
            if let Some(s) = admin {
                s.check(tx)?;
            }
            if let Some(prev) = old {
                if !next.enabled
                    || prev.active.clients != next.active.clients
                    || prev.active.manifest.capabilities != next.active.manifest.capabilities
                    || prev.active.manifest.operations != next.active.manifest.operations
                {
                    for c in &prev.active.clients {
                        for table in ["grants", "codes", "devices"] {
                            tx.execute(
                                &format!("DELETE FROM {table} WHERE client_id=?1"),
                                [&c.id],
                            )?;
                        }
                    }
                    for c in &prev.active.clients {
                        tx.execute(
                            "DELETE FROM pending WHERE json_extract(request,'$.client_id')=?1",
                            [&c.id],
                        )?;
                    }
                }
                if prev.data_id != next.data_id {
                    tx.execute(
                        "INSERT OR IGNORE INTO inactive_data VALUES(?1,?2)",
                        params![prev.active.id(), prev.data_id],
                    )?;
                }
            }
            tx.execute(
                "DELETE FROM inactive_data WHERE service_id=?1 AND data_id=?2",
                params![next.active.id(), next.data_id],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO installed(service_id,record) VALUES(?1,?2)",
                params![next.active.id(), json],
            )?;
            Ok(())
        })
        .await
}
