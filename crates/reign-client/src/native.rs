// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Browser-free login for trusted, first-party applications. A new address
//! first yields an UNTRUSTED certificate. The application must compare its
//! SHA-256 fingerprint with the one supplied by the server operator.
use super::{B64, Profile, TokenResponse, Tokens};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use oauth2::{PkceCodeChallenge, PkceCodeVerifier};
use route::{ClientConfig, Codec, Connection, Credentials, Mode, Open, Protection, RootCertStore};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{net::TcpStream, time::timeout};
use url::Url;
use zeroize::Zeroizing;

const SERVER: &str = "route.reign.invalid";
const DEFAULT_PORT: u16 = 8788;

/// The address is only a dial target. Never put passwords or a bearer token
/// in its authority, query string, path or fragment.
fn endpoint(raw: &str) -> Result<(String, u16)> {
    let bad = || anyhow::anyhow!("请输入 route://主机:端口");
    ensure!(
        raw.len() <= 512
            && raw.starts_with("route://")
            && !raw.chars().any(|c| c.is_whitespace() || c.is_control())
            && !raw[8..].contains(['@', '/', '?', '#', '\\', '%'])
            && !raw.ends_with(':'),
        "请输入 route://主机:端口"
    );
    let url = Url::parse(raw).map_err(|_| bad())?;
    let host = url.host_str().ok_or_else(bad)?.trim_matches(['[', ']']);
    let port = url.port().unwrap_or(DEFAULT_PORT);
    ensure!(
        port != 0
            && !host.is_empty()
            && host.len() <= 253
            && host.is_ascii()
            && host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".:-".contains(&c)),
        "Route 地址或端口无效"
    );
    Ok((host.to_owned(), port))
}
async fn resolve(address: &str) -> Result<SocketAddr> {
    let (host, port) = endpoint(address)?;
    timeout(
        Duration::from_secs(6),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await??
    .filter(|a| !a.ip().is_unspecified() && !a.ip().is_multicast())
    .min_by_key(|a| a.is_ipv6())
    .context("无法解析 Route 地址")
}
fn fingerprint(cert: &[u8]) -> String {
    format!("{:x}", Sha256::digest(cert))
}

/// Capture only the root presented by the public Route TLS listener. Every
/// method *rejects* the handshake, even if a certificate is syntactically
/// valid. There is no accepted TLS stream and no Route AUTH on this path.
#[derive(Debug)]
struct RejectProbe(Arc<OnceLock<Vec<u8>>>);
impl ServerCertVerifier for RejectProbe {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if let [root] = chain
            && root.len() <= 8192
        {
            let _ = self.0.set(root.as_ref().to_vec());
        }
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("pairing probe only".into()))
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("pairing probe only".into()))
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
pub struct PairingCandidate {
    address: String,
    root: Vec<u8>,
}
impl PairingCandidate {
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.root)
    }
    /// Supply the independently verified fingerprint. A changed fingerprint
    /// must never silently replace the old one.
    pub fn verify(self, expected: &str) -> Result<TrustedServer> {
        let actual = self.fingerprint();
        ensure!(
            actual.eq_ignore_ascii_case(expected.trim()),
            "服务器指纹不一致，已中止登录"
        );
        let server = TrustedServer {
            address: self.address,
            sha256: actual,
            ca_der: B64.encode(self.root),
        };
        server.roots()?;
        Ok(server)
    }
}
/// Persist in the application's trusted settings. Contains no login secret.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedServer {
    address: String,
    sha256: String,
    ca_der: String,
}
impl TrustedServer {
    pub fn address(&self) -> &str {
        &self.address
    }
    pub fn fingerprint(&self) -> &str {
        &self.sha256
    }
    fn roots(&self) -> Result<RootCertStore> {
        endpoint(&self.address)?;
        ensure!(self.ca_der.len() <= 11000, "无效的服务器证书");
        let ca = B64.decode(&self.ca_der)?;
        ensure!(fingerprint(&ca) == self.sha256, "保存的服务器指纹不一致");
        let mut trust = RootCertStore::empty();
        trust.add(CertificateDer::from(ca))?;
        Ok(trust)
    }
    /// Change only the dial address. Retain the original trust anchor.
    pub fn with_address(&self, address: &str) -> Result<Self> {
        endpoint(address)?;
        Ok(Self {
            address: address.into(),
            ..self.clone()
        })
    }
}
#[derive(Clone)]
pub struct NativeClient {
    server: TrustedServer,
    id: String,
    tcp_only: bool,
}
#[derive(Deserialize)]
pub struct Permission {
    pub id: String,
    pub label: String,
}
#[derive(Deserialize)]
pub struct Consent {
    pub issuer: String,
    pub client_id: String,
    pub name: String,
    pub permissions: Vec<Permission>,
    pub expires_in: u32,
    ticket: String,
}
pub struct NativeLogin {
    pub consent: Consent,
    connection: Connection,
    verifier: PkceCodeVerifier,
}
impl Drop for NativeLogin {
    fn drop(&mut self) {
        self.connection.close()
    }
}
fn op(name: &str) -> Open {
    Open::new(
        "core",
        1,
        name,
        Mode::Unary,
        Codec::Json,
        Protection::Transport,
        15000,
    )
}
async fn request<T: DeserializeOwned>(
    c: &Connection,
    method: &str,
    data: &impl Serialize,
) -> Result<T> {
    let body = serde_json::to_vec(data)?;
    let result = c.unary(op(method), body).await?;
    serde_json::from_slice(&result).map_err(|_| anyhow::anyhow!("无效的 Reign 响应"))
}
impl NativeClient {
    /// No user, password, session or HTTP request is sent during discovery.
    pub async fn discover(address: &str) -> Result<PairingCandidate> {
        let addr = resolve(address).await?;
        let root = Arc::new(OnceLock::new());
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RejectProbe(root.clone())))
        .with_no_client_auth();
        config.alpn_protocols = vec![b"route/1".to_vec()];
        timeout(Duration::from_secs(10), async {
            let tcp = TcpStream::connect(addr).await?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            ensure!(
                connector
                    .connect(ServerName::try_from(SERVER)?, tcp)
                    .await
                    .is_err(),
                "意外的信任探测状态"
            );
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("连接 Reign 超时")??;
        Ok(PairingCandidate {
            address: address.into(),
            root: root
                .get()
                .context("无法读取服务器指纹，请检查 Route 端口和版本")?
                .clone(),
        })
    }
    pub fn new(server: TrustedServer, client_id: &str) -> Result<Self> {
        server.roots()?;
        ensure!(
            !client_id.is_empty() && client_id.len() <= 64,
            "客户端 ID 无效"
        );
        Ok(Self {
            server,
            id: client_id.into(),
            tcp_only: false,
        })
    }
    pub fn tcp_only(mut self, yes: bool) -> Self {
        self.tcp_only = yes;
        self
    }
    pub fn server(&self) -> &TrustedServer {
        &self.server
    }
    pub async fn route_config(&self) -> Result<ClientConfig> {
        let mut cfg = ClientConfig::new(
            resolve(&self.server.address).await?,
            SERVER,
            self.server.roots()?,
        );
        if self.tcp_only {
            cfg.settings.paths = route::Paths::TcpTls;
        }
        Ok(cfg)
    }
    async fn channel(&self) -> Result<Connection> {
        let (_, nonce) = PkceCodeChallenge::new_random_sha256();
        Ok(self
            .route_config()
            .await?
            .connect(Credentials::new("reign-login", nonce.secret().as_bytes()))
            .await?)
    }
    pub async fn begin(&self, scopes: &[&str]) -> Result<NativeLogin> {
        let connection = self.channel().await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let consent: Consent = request(
            &connection,
            "login.begin",
            &serde_json::json!({
                "client_id":self.id,"scope":scopes.join(" "),"challenge":challenge.as_str()
            }),
        )
        .await?;
        let mut offered = consent
            .permissions
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>();
        offered.sort_unstable();
        let mut requested = scopes.to_vec();
        requested.sort_unstable();
        ensure!(
            consent.client_id == self.id && requested == offered,
            "返回的应用或授权范围不匹配"
        );
        Ok(NativeLogin {
            consent,
            connection,
            verifier,
        })
    }
    pub async fn connect(&self, tokens: &Tokens) -> Result<Connection> {
        Ok(self
            .route_config()
            .await?
            .connect(Credentials::new(
                "reign-access",
                tokens.access_token().secret().as_bytes(),
            ))
            .await?)
    }
    pub async fn profile(&self, tokens: &Tokens) -> Result<Profile> {
        let conn = self.connect(tokens).await?;
        let profile = request(&conn, "identity.get", &serde_json::json!({})).await;
        conn.close();
        profile
    }
    pub async fn reauthenticate(&self, conn: &Connection, tokens: &Tokens) -> Result<()> {
        conn.reauthenticate(Credentials::new(
            "reign-access",
            tokens.access_token().secret().as_bytes(),
        ))
        .await?;
        Ok(())
    }
    pub async fn refresh(&self, token: &str) -> Result<Tokens> {
        let conn = self.channel().await?;
        let result = request(
            &conn,
            "login.refresh",
            &serde_json::json!({"client_id":self.id,"token":token}),
        )
        .await;
        conn.close();
        result
    }
    pub async fn revoke(&self, tokens: &Tokens) -> Result<()> {
        let token = tokens
            .refresh_token()
            .map(|t| t.secret())
            .unwrap_or_else(|| tokens.access_token().secret());
        let conn = self.channel().await?;
        let reply: serde_json::Value = request(
            &conn,
            "login.revoke",
            &serde_json::json!({"client_id":self.id,"token":token}),
        )
        .await?;
        conn.close();
        ensure!(reply["ok"] == true, "未确认撤销授权");
        Ok(())
    }
}
impl NativeLogin {
    /// Show the server-supplied app and permissions first. Call only after
    /// explicit approval, and do not store the password.
    pub async fn approve(self, username: &str, password: String) -> Result<Tokens> {
        #[derive(Serialize)]
        struct Proof<'a> {
            username: &'a str,
            password: &'a str,
            ticket: &'a str,
        }
        #[derive(Deserialize)]
        struct Approved {
            code: String,
        }
        let password = Zeroizing::new(password);
        let response: Approved = request(
            &self.connection,
            "login.approve",
            &Proof {
                username,
                password: &password,
                ticket: &self.consent.ticket,
            },
        )
        .await?;
        drop(password);
        request(
            &self.connection,
            "login.exchange",
            &serde_json::json!({"code":response.code,"verifier":self.verifier.secret()}),
        )
        .await
    }
    pub async fn cancel(self) -> Result<()> {
        let _: serde_json::Value =
            request(&self.connection, "login.cancel", &serde_json::json!({})).await?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoints_are_only_dial_addresses() {
        assert_eq!(
            endpoint("route://[::1]:8888").unwrap(),
            ("::1".into(), 8888)
        );
        assert_eq!(endpoint("route://home").unwrap().1, 8788);
        for bad in [
            "https://host",
            "route://u@host:1",
            "route://host:0",
            "route://h/x",
            "route://h#ca",
            "route://h?password=test",
            "route://h/..",
            "route://h:65536",
            "route://@host",
            "route://%41",
        ] {
            assert!(endpoint(bad).is_err(), "{bad}");
        }
    }
}
