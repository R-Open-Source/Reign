// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Native service SDK. Startup identity is supplied once on the child's stdin.
//! A service only exposes reverse Route calls, never a listening HTTP socket.
#[cfg(all(doctest, feature = "postgres"))]
#[doc = include_str!("../../../docs/integration.md")]
mod integration_examples {}
#[cfg(feature = "postgres")]
mod database;
mod files;
mod objects;
pub use objects::*;
mod resources;
#[cfg(feature = "postgres")]
pub use database::ServiceDb;
pub use files::Cache;
pub use resources::*;
#[cfg(feature = "postgres")]
pub use sqlx;

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
pub use route;
use route::{
    Admission, Call, CertificateDer, ClientConfig, Code, Codec, Connection, Credentials, Host,
    Identity, Lease, LeaseKind, Mode, Open, PrivateKeyDer, Protection, Role, RootCertStore,
    SessionInfo, Stream,
};
use serde::{Deserialize, Serialize};
use std::{io::Read, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub service_id: String,
    pub instance_id: String,
    pub release: String,
    pub api_major: u16,
    pub manifest_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registered {
    pub registration_id: String,
    pub connection_epoch: u64,
    pub generation: u64,
    pub renew_ms: u32,
    pub ttl_ms: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    pub registration: Registration,
    pub address: SocketAddr,
    pub data_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<Resources>,
    pub server_ca: String,
    pub client_cert: String,
    pub client_key: String,
}
impl Bootstrap {
    pub fn read() -> Result<Self> {
        let mut input = Zeroizing::new(Vec::new());
        std::io::stdin().take(65537).read_to_end(&mut input)?;
        ensure!(input.len() <= 65536, "bootstrap too large");
        serde_json::from_slice(&input).context("invalid Reign bootstrap")
    }

    /// Call only once migrations and local health checks have succeeded.
    pub async fn serve(self, handler: Arc<dyn Host>) -> Result<()> {
        self.serve_with_init(handler, async { Ok(()) }).await
    }
    /// This future may use the managed file channel. It must finish before
    /// the candidate can receive user calls. An error aborts the cutover.
    pub async fn serve_with_init(
        mut self,
        handler: Arc<dyn Host>,
        init: impl std::future::Future<Output = Result<()>>,
    ) -> Result<()> {
        ensure!(
            self.address.ip().is_loopback(),
            "managed gateway must be local"
        );
        let mut trust = RootCertStore::empty();
        trust.add(CertificateDer::from(B64.decode(&self.server_ca)?))?;
        let mut cfg = ClientConfig::new(self.address, "localhost", trust);
        cfg.role = Role::Service;
        cfg.settings.paths = route::Paths::TcpTls;
        let key = Zeroizing::new(std::mem::take(&mut self.client_key));
        cfg.identity = Some(Identity {
            chain: vec![CertificateDer::from(B64.decode(&self.client_cert)?)],
            key: PrivateKeyDer::Pkcs8(B64.decode(key.as_bytes())?.into()),
        });
        let host = Adapter {
            identity: self.registration.clone(),
            handler,
        };
        let connection = cfg
            .connect_with(Credentials::new("mtls", Vec::new()), Some(Arc::new(host)))
            .await?;
        let body = connection
            .unary(
                core("instances.register"),
                serde_json::to_vec(&self.registration)?,
            )
            .await?;
        let grant: Registered = serde_json::from_slice(&body)?;
        ensure!(
            grant.renew_ms > 0 && grant.renew_ms < grant.ttl_ms && grant.ttl_ms <= 15000,
            "invalid lease interval"
        );
        connection.leases().bind_instance(&grant.registration_id)?;
        let connection = Arc::new(connection);
        if let Some(resources) = &self.resources {
            let _ = resources.channel.set(Arc::downgrade(&connection));
        }
        let worker = renew(connection.clone(), grant);
        tokio::pin!(worker);
        let initialize = async {
            init.await?;
            let reply = connection.unary(core("instances.ready"), "{}").await?;
            ensure!(reply.as_ref() == br#"{"ok":true}"#, "ready refused");
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {biased;
            result=&mut worker=>{result?;anyhow::bail!("connection closed before readiness")}
            result=initialize=>result?,
        }
        worker.await
    }
}
pub fn core(operation: &str) -> Open {
    Open::new(
        "core",
        1,
        operation,
        Mode::Unary,
        Codec::Json,
        Protection::Transport,
        5000,
    )
}
async fn renew(conn: Arc<Connection>, reg: Registered) -> Result<()> {
    let mut timer = tokio::time::interval(Duration::from_millis(reg.renew_ms.into()));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut epoch = 0;
    loop {
        tokio::select! {
            _=conn.closed()=>return Ok(()),
            _=timer.tick()=>{
                epoch+=1;
                conn.send_lease(Lease{kind:LeaseKind::Instance,reference:reg.registration_id.clone(),epoch,ttl_ms:reg.ttl_ms,until_ms:None})?;
            }
        }
    }
}
/// Trusted metadata delivered by Reign on an authenticated reverse OPEN.
/// Product-specific permissions and device ownership remain the service's job.
#[derive(Clone, Copy)]
pub struct CallContext<'a> {
    pub issuer: &'a str,
    pub sub: &'a str,
    pub client_id: &'a str,
    pub app_id: &'a str,
    pub space_id: &'a str,
    pub scope: &'a str,
    pub grant_id: &'a str,
    pub session_id: &'a str,
    /// Public Route peer at QUIC admission. Absent over TCP or without manifest opt-in.
    /// Sensitive transport metadata. Never persist it or put it in audit or logs.
    pub udp_source: Option<SocketAddr>,
    pub request_id: &'a str,
    pub generation: u64,
    pub connection_epoch: u64,
}

impl<'a> CallContext<'a> {
    pub fn from_open(o: &'a Open) -> route::Result<Self> {
        let ctx = o.context.as_ref().ok_or(Code::Forbidden)?;
        let field = |k: &str| {
            let s = ctx.get(k).ok_or(Code::Forbidden)?.text()?;
            if s.is_empty() {
                return Err(Code::Forbidden);
            }
            Ok(s)
        };
        let number = |k: &str| ctx.get(k).ok_or(Code::Forbidden)?.uint();
        let Some(route::Value::Array(scopes)) = ctx.get("scopes") else {
            return Err(Code::Forbidden);
        };
        let [scope] = scopes.as_slice() else {
            return Err(Code::Forbidden);
        };
        let scope = scope.text()?;
        if field("service_id")? != o.service_id
            || number("api_major")? != u64::from(o.api_major)
            || field("operation")? != o.operation
            || !scope
                .split_once(':')
                .is_some_and(|(id, cap)| id == o.service_id && !cap.is_empty())
        {
            return Err(Code::Forbidden);
        }
        Ok(Self {
            issuer: field("issuer")?,
            sub: field("sub")?,
            client_id: field("client_id")?,
            app_id: field("app_id")?,
            space_id: field("space_id")?,
            scope,
            grant_id: field("grant_id")?,
            session_id: field("session_id")?,
            udp_source: ctx
                .get("udp_source")
                .map(|v| {
                    if o.mode != Mode::Unary || o.protection != Protection::Transport {
                        return Err(Code::Forbidden);
                    }
                    let addr = v
                        .text()?
                        .parse::<SocketAddr>()
                        .map_err(|_| Code::Forbidden)?;
                    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
                        return Err(Code::Forbidden);
                    }
                    Ok(addr)
                })
                .transpose()?,
            request_id: field("request_id")?,
            generation: number("generation")?,
            connection_epoch: number("connection_epoch")?,
        })
    }
}

struct Adapter {
    identity: Registration,
    handler: Arc<dyn Host>,
}
#[route::async_trait]
impl Host for Adapter {
    async fn authorize(&self, s: &SessionInfo, o: &Open) -> route::Result<Admission> {
        if s.role != Role::Service || !s.leases.ready() {
            return Err(Code::Forbidden);
        }
        let ctx = o.context.as_ref().ok_or(Code::Forbidden)?;
        let field = |k: &str| ctx.get(k).ok_or(Code::Forbidden)?.text();
        let request_id = field("request_id")?;
        if o.service_id == "core"
            && o.operation == "instances.health"
            && o.api_major == 1
            && o.mode == Mode::Unary
            && o.codec == Codec::Json
            && o.protection == Protection::Transport
        {
            return Ok(Admission::new(request_id, o.budget_ms));
        }
        if o.service_id != self.identity.service_id
            || o.api_major != self.identity.api_major
            || CallContext::from_open(o).is_err()
        {
            return Err(Code::Forbidden);
        }
        let mut admission = self.handler.authorize(s, o).await?;
        admission.request_id = request_id.into();
        Ok(admission)
    }
    async fn dispatch(&self, call: Call, stream: &mut Stream) -> route::Result<()> {
        if call.open.service_id == "core" {
            if stream.recv().await?.as_deref() != Some(b"{}") || stream.recv().await?.is_some() {
                return Err(Code::InvalidArgument);
            }
            return stream.send(r#"{"ok":true}"#).await;
        }
        self.handler.dispatch(call, stream).await
    }
    fn close(&self, closed: route::Closed) {
        self.handler.close(closed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use route::{Map, Value};

    #[test]
    fn udp_source_is_optional_validated_and_only_available_on_unary_transport() {
        let mut o = Open::new(
            "demo",
            1,
            "check",
            Mode::Unary,
            Codec::Json,
            Protection::Transport,
            1000,
        );
        o.context = Some(Map::from([
            ("issuer".into(), "test".into()),
            ("sub".into(), "account".into()),
            ("client_id".into(), "client".into()),
            ("app_id".into(), "demo".into()),
            ("service_id".into(), "demo".into()),
            ("api_major".into(), 1u64.into()),
            ("operation".into(), "check".into()),
            ("space_id".into(), "space".into()),
            ("grant_id".into(), "grant".into()),
            ("session_id".into(), "session".into()),
            ("request_id".into(), "request".into()),
            ("generation".into(), 1u64.into()),
            ("connection_epoch".into(), 1u64.into()),
            ("scopes".into(), Value::Array(vec!["demo:read".into()])),
        ]));
        assert_eq!(CallContext::from_open(&o).unwrap().udp_source, None);
        for invalid in [
            "example.org:443",
            "0.0.0.0:1234",
            "10.0.0.1:0",
            "[ff02::1]:4567",
        ] {
            o.context
                .as_mut()
                .unwrap()
                .insert("udp_source".into(), invalid.into());
            assert!(CallContext::from_open(&o).is_err());
        }
        for addr in ["10.1.2.3:12345", "[fd00::2]:16789"] {
            o.context
                .as_mut()
                .unwrap()
                .insert("udp_source".into(), addr.into());
            assert_eq!(
                CallContext::from_open(&o).unwrap().udp_source,
                Some(addr.parse().unwrap())
            );
        }
        o.mode = Mode::Bidi;
        assert!(CallContext::from_open(&o).is_err());
        o.mode = Mode::Unary;
        o.protection = Protection::EndToEnd;
        assert!(CallContext::from_open(&o).is_err());
    }
}
