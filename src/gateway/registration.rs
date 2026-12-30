// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::Gateway;
use crate::auth::secret;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reign_service::{Bootstrap, Registered, Registration};
use route::{
    Admission, Call, Code, Connection, Credentials, Host, Map, Peer, Principal, Role, SessionInfo,
    Stream, Value,
};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::sync::oneshot;

pub struct Pending {
    pub expected: Registration,
    pub files: Option<crate::objects::Binding>,
    pub generation: u64,
    pub tx: oneshot::Sender<(Connection, u64)>,
}
pub struct Approval {
    pub bootstrap: Bootstrap,
    pub rx: oneshot::Receiver<(Connection, u64)>,
    cert: Vec<u8>,
    pending: Arc<Mutex<HashMap<Vec<u8>, Pending>>>,
}
impl Drop for Approval {
    fn drop(&mut self) {
        self.pending.lock().unwrap().remove(&self.cert);
    }
}
impl Gateway {
    pub fn approve(
        &self,
        expected: Registration,
        generation: u64,
        data_dir: PathBuf,
        files: Option<crate::objects::Binding>,
    ) -> Result<Approval> {
        let identity = self.private.issue("instance.localhost", true)?;
        let cert = identity.chain[0].as_ref().to_vec();
        let bootstrap = Bootstrap {
            registration: expected.clone(),
            data_dir,
            resources: None,
            address: self.internal_addr,
            server_ca: B64.encode(self.private.cert.as_ref()),
            client_cert: B64.encode(&cert),
            client_key: B64.encode(identity.key.secret_der()),
        };
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(
            cert.clone(),
            Pending {
                expected,
                files,
                generation,
                tx,
            },
        );
        Ok(Approval {
            bootstrap,
            rx,
            cert,
            pending: self.pending.clone(),
        })
    }
}

// One listener-side host per handshake. A unique approved leaf is issued
// for each launch. No application can claim an arbitrary service identity.
#[derive(Default)]
pub struct Channel {
    expected: Mutex<Option<Pending>>,
    registered: tokio::sync::Notify,
    files: std::sync::OnceLock<Option<crate::objects::Binding>>,
    prepared: std::sync::OnceLock<()>,
    identity: std::sync::OnceLock<Registration>,
    epoch: std::sync::atomic::AtomicU64,
}
pub struct RegistrationHost {
    pub app: std::sync::Weak<crate::App>,
    pub pending: Arc<Mutex<HashMap<Vec<u8>, Pending>>>,
    pub channel: Channel,
}
#[route::async_trait]
impl Host for RegistrationHost {
    async fn authenticate(
        &self,
        p: &Peer,
        r: Role,
        c: &Credentials,
        old: Option<&Principal>,
    ) -> route::Result<Principal> {
        if r != Role::Service || old.is_some() || c.scheme != "mtls" || !c.proof.is_empty() {
            return Err(Code::Unauthenticated);
        }
        let cert = p.certificates.first().ok_or(Code::Unauthenticated)?;
        let pending = self
            .pending
            .lock()
            .unwrap()
            .remove(cert.as_ref())
            .ok_or(Code::Forbidden)?;
        let id = pending.expected.instance_id.clone();
        *self.channel.expected.lock().unwrap() = Some(pending);
        Ok(Principal::new(id, secret(), u32::MAX))
    }
    async fn authorize(&self, session: &SessionInfo, o: &route::Open) -> route::Result<Admission> {
        if o.operation == "instances.files" {
            let mut expected = reign_service::file_open();
            expected.budget_ms = o.budget_ms;
            if *o != expected
                || session.role != Role::Service
                || session.principal.is_none()
                || o.budget_ms > 15000
                || self.channel.files.get().and_then(Option::as_ref).is_none()
                || (self.channel.identity.get().is_some() && !session.leases.ready())
            {
                return Err(Code::Forbidden);
            }
            let mut a = Admission::new(secret(), o.budget_ms);
            a.limits = reign_service::file_limits();
            return Ok(a);
        }
        let business = o.operation == "instances.audit";
        if business && (self.channel.identity.get().is_none() || !session.leases.ready()) {
            return Err(Code::Forbidden);
        }
        let mut expected = reign_service::core(if business {
            "instances.audit"
        } else if o.operation == "instances.ready" && self.channel.files.get().is_some() {
            "instances.ready"
        } else {
            "instances.register"
        });
        expected.budget_ms = o.budget_ms;
        if *o != expected
            || session.role != Role::Service
            || o.budget_ms > 5000
            || session.principal.is_none()
        {
            return Err(Code::Forbidden);
        }
        let mut a = Admission::new(secret(), o.budget_ms);
        a.limits.message_max = 4096;
        Ok(a)
    }
    async fn dispatch(&self, call: Call, s: &mut Stream) -> route::Result<()> {
        if call.open.operation == "instances.files" {
            let binding = self
                .channel
                .files
                .get()
                .and_then(Option::as_ref)
                .ok_or(Code::Forbidden)?;
            return self
                .app
                .upgrade()
                .ok_or(Code::Unavailable)?
                .objects
                .dispatch(binding, s)
                .await;
        }
        let buf = s.recv().await?.ok_or(Code::InvalidArgument)?;
        if call.open.operation == "instances.ready" {
            if buf.as_ref() != b"{}" || s.recv().await?.is_some() {
                return Err(Code::InvalidArgument);
            }
            self.channel.prepared.set(()).map_err(|_| Code::Forbidden)?;
            s.send(br#"{"ok":true}"#.to_vec()).await?;
            self.channel.registered.notify_one();
            return Ok(());
        }
        if call.open.operation == "instances.audit" {
            if s.recv().await?.is_some() {
                return Err(Code::InvalidArgument);
            }
            let event: reign_service::AuditEvent =
                serde_json::from_slice(&buf).map_err(|_| Code::InvalidArgument)?;
            if !event.valid() {
                return Err(Code::InvalidArgument);
            }
            let app = self.app.upgrade().ok_or(Code::Unavailable)?;
            let reg = self.channel.identity.get().ok_or(Code::Forbidden)?;
            let running = app.managed.acquire(&reg.service_id)?;
            if running.live.origin.instance != reg.instance_id
                || !running
                    .record
                    .active
                    .manifest
                    .audit
                    .as_ref()
                    .is_some_and(|a| a.enabled)
            {
                return Err(Code::Forbidden);
            }
            let (user, operation) = running
                .live
                .requests
                .lock()
                .unwrap()
                .get(&event.request_id)
                .cloned()
                .ok_or(Code::Forbidden)?;
            let service = reg.service_id.clone();
            let mut conn = app.db.pool.acquire().await.map_err(|_| Code::Internal)?;
            crate::audit::business(&mut conn, &user, &service, &operation, &event)
                .await
                .map_err(|_| Code::Internal)?;
            return s.send(br#"{"ok":true}"#.to_vec()).await;
        }
        let req: Registration = serde_json::from_slice(&buf).map_err(|_| Code::InvalidArgument)?;
        if s.recv().await?.is_some() {
            return Err(Code::InvalidArgument);
        }
        let generation = {
            let lock = self.channel.expected.lock().unwrap();
            let pending = lock.as_ref().ok_or(Code::Forbidden)?;
            if req != pending.expected {
                return Err(Code::Forbidden);
            }
            self.channel
                .files
                .set(pending.files.clone())
                .map_err(|_| Code::Forbidden)?;
            pending.generation
        };
        let reg = Registered {
            registration_id: secret(),
            connection_epoch: rand::random::<u64>().max(1),
            generation,
            renew_ms: 5000,
            ttl_ms: 15000,
        };
        call.session.leases.bind_instance(&reg.registration_id)?;
        s.send(serde_json::to_vec(&reg).map_err(|_| Code::Internal)?)
            .await?;
        self.channel
            .epoch
            .store(reg.connection_epoch, std::sync::atomic::Ordering::Release);
        Ok(())
    }
}
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn context(id: &str, until: u64) -> Map {
    Map::from([
        ("request_id".into(), Value::from(id)),
        ("lease_epoch".into(), 1u64.into()),
        ("lease_until_ms".into(), until.into()),
    ])
}

impl RegistrationHost {
    pub async fn ready(&self, c: Connection) -> Result<()> {
        tokio::select! {
            _=self.channel.registered.notified()=>{},
            _=c.closed()=>anyhow::bail!("服务在完成注册前退出"),
        }
        while !c.leases().ready() {
            ensure!(!c.is_closed(), "服务连接已关闭");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let mut probe = reign_service::core("instances.health");
        probe.context = Some(context(&secret(), now_ms() + 5000));
        ensure!(
            c.unary(probe, "{}").await?.as_ref() == br#"{"ok":true}"#,
            "服务自检失败"
        );
        let pending = self
            .channel
            .expected
            .lock()
            .unwrap()
            .take()
            .context("启动许可已过期")?;
        self.channel
            .identity
            .set(pending.expected.clone())
            .map_err(|_| anyhow::anyhow!("重复注册"))?;
        pending
            .tx
            .send((
                c,
                self.channel
                    .epoch
                    .load(std::sync::atomic::Ordering::Acquire),
            ))
            .map_err(|_| anyhow::anyhow!("服务注册已取消"))
    }
}
