// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! The browser uses a local loopback adapter. The only remote wire operations
//! are explicit, bounded Route calls. There is no target URL or generic proxy.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use route::{CallLimits, Code, Codec, Mode, Open, Protection, Stream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{net::SocketAddr, time::Duration};
use zeroize::Zeroize;

pub const SCHEME: &str = "reign-portal";
pub const CHUNK: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 8 * 1024 * 1024;
pub const MAX_UPLOAD: usize = 96 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub version: u8,
    pub issuer: String,
    pub address: SocketAddr,
    pub ca_der: String,
    pub key: String,
}

impl Drop for Profile {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Profile {
    pub fn browser_port(&self) -> anyhow::Result<u16> {
        let url = url::Url::parse(&self.issuer)?;
        anyhow::ensure!(
            url.scheme() == "http"
                && url.host_str() == Some("localhost")
                && url.origin().ascii_serialization() == self.issuer
                && url.port().is_some_and(|p| p != 0),
            "本机入口需使用 http://localhost:<端口>"
        );
        Ok(url.port().unwrap())
    }

    pub fn config(&self, tcp: bool) -> anyhow::Result<route::ClientConfig> {
        self.browser_port()?;
        anyhow::ensure!(
            self.version == 1
                && self.address.port() != 0
                && !self.address.ip().is_unspecified()
                && B64.decode(&self.key)?.len() == 32,
            "入口配置无效"
        );
        let mut roots = route::RootCertStore::empty();
        roots.add(route::CertificateDer::from(B64.decode(&self.ca_der)?))?;
        let mut config = route::ClientConfig::new(self.address, "localhost", roots);
        if tcp {
            config.settings.paths = route::Paths::TcpTls;
        }
        Ok(config)
    }
}

pub struct Endpoint {
    pub method: &'static str,
    pub path: &'static str,
    pub operation: &'static str,
}
macro_rules! endpoints {
    ($($method:ident $path:literal => $op:literal),+ $(,)?) => {
        pub static ENDPOINTS: &[Endpoint] = &[$(Endpoint {
            method: stringify!($method), path: $path, operation: concat!("portal.", $op)
        }),+];
    };
}
endpoints! {
    GET "/" => "account",
    GET "/login" => "login.form",
    POST "/login" => "login.submit",
    POST "/logout" => "logout",
    POST "/account/password" => "account.password",
    POST "/account/revoke" => "account.revoke",
    GET "/device" => "device.form",
    POST "/device" => "device.decide",
    GET "/oauth/authorize" => "oauth.form",
    POST "/oauth/authorize" => "oauth.decide",
    POST "/oauth/device/code" => "oauth.device",
    POST "/oauth/token" => "oauth.token",
    POST "/oauth/revoke" => "oauth.revoke",
    GET "/.well-known/oauth-authorization-server" => "discovery",
    GET "/health" => "health",
    GET "/style.css" => "assets.style",
    GET "/account.js" => "assets.account",
    GET "/identity.svg" => "assets.identity",
    GET "/mark.svg" => "assets.mark",
    GET "/services.js" => "assets.services",
    GET "/resources.js" => "assets.resources",
    GET "/admin/setup" => "setup.form",
    POST "/admin/setup" => "setup.create",
    GET "/admin/storage" => "storage.view",
    POST "/admin/storage" => "storage.configure",
    GET "/admin/connect" => "connect.list",
    POST "/admin/connect" => "connect.change",
    POST "/admin/connect/invite" => "connect.invite",
    GET "/admin/connect.js" => "connect.script",
    GET "/admin/data" => "data.list",
    POST "/admin/data/action" => "data.change",
    POST "/admin/data/config" => "data.configure",
    GET "/admin/logs" => "logs.view",
    POST "/admin/logs/policy" => "logs.policy",
    GET "/admin/logs/download" => "logs.download",
    GET "/admin/logs/diagnostic" => "logs.diagnostic",
    GET "/admin/audit" => "audit.view",
    GET "/admin/audit/download" => "audit.download",
    GET "/admin/users" => "users.list",
    POST "/admin/users" => "users.create",
    POST "/admin/users/access" => "users.access",
    GET "/admin/modules" => "modules.list",
    POST "/admin/modules/reload" => "modules.reload",
    GET "/admin/services" => "services.list",
    POST "/admin/services/refresh" => "services.refresh",
    POST "/admin/services/upload" => "services.upload",
    POST "/admin/services/download" => "services.download",
    POST "/admin/services/action" => "services.change",
}

impl Endpoint {
    pub fn management(&self) -> bool {
        self.path.starts_with("/admin/")
    }
    pub fn upload(&self) -> bool {
        self.path == "/admin/services/upload"
    }
    pub fn max_body(&self) -> usize {
        if self.upload() {
            MAX_UPLOAD
        } else if self.method == "GET" {
            0
        } else {
            CHUNK
        }
    }
    pub fn open(&self) -> Open {
        Open::new(
            "core",
            1,
            self.operation,
            Mode::Bidi,
            Codec::Bytes,
            Protection::Transport,
            5000,
        )
    }
}

pub fn limits() -> CallLimits {
    CallLimits {
        message_max: CHUNK as u32,
        idle: Duration::from_secs(125),
        lifetime: Duration::from_secs(240),
        bytes_per_second: Some(64 * 1024 * 1024),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub query: Option<String>,
    pub session: Option<String>,
    pub login: Option<String>,
    pub csrf: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Output {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

pub fn allowed_header(name: &str) -> bool {
    matches!(
        name,
        "content-type"
            | "content-disposition"
            | "set-cookie"
            | "location"
            | "cache-control"
            | "pragma"
            | "referrer-policy"
            | "x-content-type-options"
            | "x-frame-options"
            | "content-security-policy"
            | "www-authenticate"
            | "retry-after"
    )
}

pub async fn receive_meta<T: DeserializeOwned>(stream: &mut Stream) -> route::Result<T> {
    let msg = stream.recv().await?.ok_or(Code::InvalidArgument)?;
    if msg.len() > 16384 {
        return Err(Code::TooLarge);
    }
    serde_json::from_slice(&msg).map_err(|_| Code::InvalidArgument)
}

pub async fn receive_body(stream: &mut Stream, max: usize) -> route::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.recv().await? {
        if chunk.is_empty() || bytes.len() + chunk.len() > max {
            return Err(Code::TooLarge);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub async fn send<T: Serialize>(stream: &mut Stream, head: &T, bytes: &[u8]) -> route::Result<()> {
    stream
        .send(serde_json::to_vec(head).map_err(|_| Code::Internal)?)
        .await?;
    for chunk in bytes.chunks(CHUNK) {
        stream.send(chunk.to_vec()).await?;
    }
    stream.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_actions_are_explicit_and_unique() {
        let mut ops = std::collections::BTreeSet::new();
        let mut actions = std::collections::BTreeSet::new();
        for endpoint in ENDPOINTS {
            assert!(ops.insert(endpoint.operation));
            assert!(actions.insert((endpoint.method, endpoint.path)));
            assert!(endpoint.operation.starts_with("portal."));
            assert!(!endpoint.path.starts_with("/api/"));
            if endpoint.max_body() > CHUNK {
                assert!(endpoint.management() && endpoint.upload());
            }
        }
    }
}
