// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Browser-free login for trusted, first-party applications. A new address
//! first yields an UNTRUSTED certificate. The application must compare its
//! SHA-256 fingerprint with the one supplied by the server operator.
use super::{B64, Profile, TokenResponse, Tokens};
use crate::directory::{DirectoryOptions, OnlineDirectory};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use oauth2::{PkceCodeChallenge, PkceCodeVerifier};
use route::address::{AddressBook, AddressClient, AddressKind, VersionMark, parse_address};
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
use zeroize::Zeroizing;

const SERVER: &str = "route.reign.invalid";

/// The address is only a dial target. Never put passwords or a bearer token
/// in its authority, query string, path or fragment.
fn endpoint(raw: &str) -> Result<(String, u16)> {
    match parse_address(raw).context("请输入有效的 Route 直连地址")? {
        AddressKind::Direct { host, port } => Ok((host, port)),
        _ => anyhow::bail!("加密地址或永久 ID 请使用配对文件"),
    }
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
        parse_address(&self.address)?;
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
    pairing: Option<(AddressBook, String)>,
    directory: Option<Arc<OnlineDirectory>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairingFile {
    format: u8,
    id: String,
    ca_der: String,
    issuer_public: String,
    address: String,
    #[serde(default)]
    directory: Option<String>,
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
    #[serde(default)]
    accepts_platform: bool,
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
    /// Accept a direct link after the user has confirmed the operator and
    /// destination. Pass the existing trusted server when editing a profile.
    /// A link can move the dial address, never replace a saved trust anchor.
    /// Save server() only after begin() authenticates the live endpoint.
    pub async fn from_server_link(
        link: &crate::ServerLink,
        client_id: &str,
        previous: Option<&TrustedServer>,
    ) -> Result<Self> {
        let server = if let Some(saved) = previous {
            endpoint(saved.address())?;
            ensure!(
                saved.fingerprint() == link.fingerprint(),
                "链接与已信任的服务器指纹不同，请先独立核对服务器身份"
            );
            saved.with_address(link.address())?
        } else {
            Self::discover(link.address())
                .await?
                .verify(link.fingerprint())?
        };
        Self::new(server, client_id)
    }

    /// Import a device-specific QR obtained from a trusted administrator.
    /// On a subsequent scan supply both the saved pairing pin and the latest
    /// version mark. Persist the new mark, pin and pairing_file() together.
    pub async fn from_device_link(
        link: &crate::DeviceLink,
        secret: &[u8],
        previous: Option<(&str, &VersionMark)>,
        client_id: &str,
    ) -> Result<(Self, VersionMark)> {
        if let Some((pin, mark)) = previous {
            ensure!(
                pin == link.fingerprint() && mark.id == link.id(),
                "设备已绑定其他入口"
            );
        }
        Self::paired(
            link.pairing_file().as_bytes(),
            link.fingerprint(),
            secret,
            previous.map(|(_, mark)| mark),
            client_id,
            None,
        )
        .await
    }

    /// Import a device-bound invitation. Obtain the pairing pin independently
    /// from the operator. Supply the last accepted mark for this ID, then save
    /// the returned mark before beginning login. Online IDs use the directory.
    /// By default, use the permanent ID. A supplied URI must match the file.
    pub async fn paired(
        file: &[u8],
        pin: &str,
        secret: &[u8],
        previous: Option<&VersionMark>,
        client_id: &str,
        uri: Option<&str>,
    ) -> Result<(Self, VersionMark)> {
        Self::paired_with_directory(
            file,
            pin,
            secret,
            previous,
            client_id,
            uri,
            DirectoryOptions::default(),
        )
        .await
    }

    /// Install a checkpoint store for automatic version persistence on new
    /// connections. A legacy locator may only be supplied by a trusted host.
    pub async fn paired_with_directory(
        file: &[u8],
        pin: &str,
        secret: &[u8],
        previous: Option<&VersionMark>,
        client_id: &str,
        uri: Option<&str>,
        options: DirectoryOptions,
    ) -> Result<(Self, VersionMark)> {
        ensure!(
            file.len() <= 16384 && secret.len() == 32,
            "无效的设备密钥或配对文件"
        );
        ensure!(
            !client_id.is_empty() && client_id.len() <= 64,
            "客户端 ID 无效"
        );
        let offer: PairingFile =
            serde_json::from_slice(file).map_err(|_| anyhow::anyhow!("配对文件格式错误"))?;
        ensure!(
            matches!((offer.format, &offer.directory), (1, None) | (2, Some(_)))
                && offer.ca_der.len() <= 11000,
            "不支持的配对配置"
        );
        let ca = B64.decode(&offer.ca_der)?;
        let issuer: [u8; 32] = B64
            .decode(offer.issuer_public)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("签发公钥无效"))?;
        if offer.directory.is_some() {
            ensure!(
                options.legacy_directory.is_none(),
                "不能覆盖已绑定的目录地址"
            );
        }
        let expected =
            reign_link::pairing_fingerprint(&ca, &issuer, &offer.id, offer.directory.as_deref());
        ensure!(
            expected.eq_ignore_ascii_case(pin.trim()),
            "配对指纹不一致，已中止登录"
        );
        let stable = format!("route://id/{}", offer.id);
        ensure!(
            matches!(parse_address(&stable)?, AddressKind::Id { .. })
                && matches!(parse_address(&offer.address)?, AddressKind::Encrypted),
            "配对配置地址无效"
        );
        let address = uri.unwrap_or(&stable);
        ensure!(
            address == stable || address == offer.address,
            "地址与配对文件不匹配"
        );
        let book = AddressBook::new().await?;
        book.trust_issuer(&issuer).await?;
        let device = book.add_device(secret).await?;
        if let Some(mark) = previous {
            ensure!(mark.id == offer.id, "设备已绑定其他入口");
            book.restore(mark).await?;
        }
        let server = TrustedServer {
            address: address.to_owned(),
            sha256: fingerprint(&ca),
            ca_der: offer.ca_der,
        };
        let roots = server.roots()?;
        let locator = offer.directory.or(options.legacy_directory);
        let directory = if let Some(uri) = locator {
            ensure!(
                address == stable,
                "已启用目录，请使用永久 ID，不能改为固定或直连地址"
            );
            endpoint(&uri)?;
            Some(Arc::new(OnlineDirectory {
                uri,
                roots,
                device,
                id: offer.id.clone(),
                book: book.clone(),
                checkpoint: options.checkpoint,
            }))
        } else {
            None
        };
        let accepted = if let Some(dir) = &directory {
            // Never reinstall the original (potentially expired) invitation
            // over a newer record. Only verified directory replies are dialed.
            dir.refresh()
                .await
                .context("无法验证在线目录中的设备配置")?
                .1
        } else {
            book.install(&offer.id, &offer.address).await?
        };
        Ok((
            Self {
                server,
                id: client_id.to_owned(),
                tcp_only: false,
                pairing: Some((book, offer.id)),
                directory,
            },
            accepted,
        ))
    }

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
        endpoint(&server.address)?;
        server.roots()?;
        ensure!(
            !client_id.is_empty() && client_id.len() <= 64,
            "客户端 ID 无效"
        );
        Ok(Self {
            server,
            id: client_id.into(),
            tcp_only: false,
            pairing: None,
            directory: None,
        })
    }
    pub fn tcp_only(mut self, yes: bool) -> Self {
        self.tcp_only = yes;
        self
    }
    pub fn server(&self) -> &TrustedServer {
        &self.server
    }
    pub fn online_directory(&self) -> Option<&str> {
        self.directory.as_ref().map(|d| d.uri.as_str())
    }
    /// Structured socket compatibility for direct endpoints. Paired clients
    /// must use address_config to keep the ID and signed certificate constraints.
    pub async fn route_config(&self) -> Result<ClientConfig> {
        ensure!(self.pairing.is_none(), "配对入口请使用 address_config");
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
    /// Only dial the approved URI in server().address() with this configuration.
    pub fn address_config(&self) -> Result<AddressClient> {
        let mut client = AddressClient::new(self.server.roots()?);
        if let Some((book, id)) = &self.pairing {
            client.book = Some(book.clone());
            client.expected_id = Some(id.clone());
            if let Some(dir) = &self.directory {
                client.directory = Some(dir.clone());
            }
        } else {
            client.direct_server_name = Some(SERVER.into());
        }
        if self.tcp_only {
            client.settings.paths = route::Paths::TcpTls;
        }
        Ok(client)
    }

    async fn channel(&self) -> Result<Connection> {
        let (_, nonce) = PkceCodeChallenge::new_random_sha256();
        Ok(self
            .address_config()?
            .connect(
                self.server.address(),
                Credentials::new("reign-login", nonce.secret().as_bytes()),
            )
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
            .address_config()?
            .connect(
                self.server.address(),
                Credentials::new("reign-access", tokens.access_token().secret().as_bytes()),
            )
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
        let mut exchange =
            serde_json::json!({"code":response.code,"verifier":self.verifier.secret()});
        // Old servers reject unknown fields. Only send the broad OS family
        // when supported, never a hostname, unique identifier or IP address.
        if self.consent.accepts_platform {
            exchange["platform"] = std::env::consts::OS.into();
        }
        request(&self.connection, "login.exchange", &exchange).await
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
    #[tokio::test]
    async fn link_cannot_replace_a_pin_or_convert_a_device_bound_identity() {
        let link = crate::ServerLink::new("route://example.org", &"a".repeat(64)).unwrap();
        let mut saved = TrustedServer {
            address: link.address().into(),
            sha256: "b".repeat(64),
            ca_der: String::new(),
        };
        let failure = NativeClient::from_server_link(&link, "app", Some(&saved)).await;
        assert!(failure.err().unwrap().to_string().contains("指纹不同"));
        saved.address = "route://id/invalid".into();
        saved.sha256 = link.fingerprint().into();
        assert!(
            NativeClient::from_server_link(&link, "app", Some(&saved))
                .await
                .is_err()
        );
    }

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
