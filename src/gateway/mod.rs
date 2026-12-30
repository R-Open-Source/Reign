// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Reign is the Route authentication and authorization host. All product data
//! travels on Route connections. Only browser/OAuth control endpoints use HTTP.
pub mod addresses;
mod client;
pub mod directory;
mod native;
pub mod portal;
mod proxy;
mod registration;
mod tls;

use crate::{Shared, config::Config, db::Db};
use anyhow::Result;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use registration::{Pending, RegistrationHost};
use route::{Paths, Role, Server, ServerConfig};
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tls::Authority;
use tokio::{sync::Semaphore, time::timeout};

pub struct Gateway {
    pub endpoint: String,
    pub public_ca: String,
    private: Authority,
    internal_addr: SocketAddr,
    pending: Arc<Mutex<HashMap<Vec<u8>, Pending>>>,
    healthy: AtomicBool,
}

pub async fn fingerprint(cfg: &Config, db: &Db) -> Result<String> {
    Ok(reign_package::hash(
        Authority::public(cfg, db).await?.cert.as_ref(),
    ))
}
impl Gateway {
    pub async fn bind(cfg: &Config, db: &Db) -> Result<(Self, Server, Server, Option<Server>)> {
        let public = Authority::public(cfg, db).await?;
        let mut identity = addresses::listener(cfg, db, &public).await?;
        // The last certificate is an untrusted pairing candidate until its
        // fingerprint is matched to the operator's independent copy.
        identity.chain.push(public.cert.clone());
        let public_server = Server::bind(cfg.route_bind, ServerConfig::new(identity)).await?;
        let host = url::Url::parse(&cfg.issuer)?.host_str().unwrap().to_owned();
        let port = cfg.route_port.unwrap_or(public_server.local_addr().port());
        // Browser metadata and startup logs keep the existing direct entry.
        // An independently configured directory target belongs in envelopes only.
        let endpoint = format!("route://{host}:{port}");
        let published = cfg.route_public.as_deref().unwrap_or(&endpoint);
        let private = Authority::new(rcgen::KeyPair::generate()?, "Reign Local Services")?;
        let mut local_cfg = ServerConfig::new(private.issue("localhost", false)?);
        local_cfg.settings.paths = Paths::TcpTls;
        local_cfg.role = Role::Service;
        local_cfg.client_trust = Some(private.trust()?);
        let local = Server::bind(cfg.service_bind, local_cfg).await?;
        let directory = directory::bind(cfg, db, &public, published).await?;
        let gateway = Self {
            endpoint,
            public_ca: B64.encode(public.cert.as_ref()),
            private,
            internal_addr: local.local_addr(),
            pending: Arc::default(),
            healthy: AtomicBool::new(true),
        };
        Ok((gateway, public_server, local, directory))
    }
    pub fn healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire)
    }
}

pub async fn listen(app: Shared, server: Server, internal: bool) {
    let limit = Arc::new(Semaphore::new(if internal { 64 } else { 512 }));
    loop {
        let incoming = tokio::select! {
            _=app.shutdown.cancelled()=>return,
            result=server.accept()=>match result{
                Ok(i)=>i,Err(_)=>{app.gateway.healthy.store(false,Ordering::Release);app.shutdown.cancel();return;}
            }
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if internal {
                let host = Arc::new(RegistrationHost {
                    app: Arc::downgrade(&app),
                    pending: app.gateway.pending.clone(),
                    channel: Default::default(),
                });
                if let Ok(Ok(conn)) =
                    timeout(Duration::from_secs(15), incoming.authenticate(host.clone())).await
                {
                    let _ = timeout(
                        Duration::from_secs(app.cfg.service_startup_seconds),
                        host.ready(conn),
                    )
                    .await;
                }
            } else {
                let host = Arc::new(client::ClientHost::new(app.clone()));
                if let Ok(Ok(c)) =
                    timeout(Duration::from_secs(15), incoming.authenticate(host.clone())).await
                {
                    tokio::select! {
                        _=app.shutdown.cancelled()=>{},
                        _=c.closed()=>{},
                        _=host.watch()=>{},
                    }
                    c.close();
                }
            }
        });
    }
}
