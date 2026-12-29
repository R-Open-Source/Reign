// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! OAuth 2.0 public client for native R Open Source apps.
//! The caller owns persistence. Keep refresh tokens in the OS credential store.
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    extract::Query,
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use oauth2::{
    AuthType, AuthUrl, AuthorizationCode, ClientId, CsrfToken, DeviceAuthorizationUrl,
    EndpointNotSet, EndpointSet, PkceCodeChallenge, RedirectUrl, RefreshToken, Scope,
    StandardDeviceAuthorizationResponse, TokenUrl, basic::BasicClient,
};
pub use oauth2::{TokenResponse, basic::BasicTokenResponse as Tokens};
pub use route;
use serde::Deserialize;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::oneshot, time::timeout};
use url::Url;

type OAuth = BasicClient<EndpointSet, EndpointSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

#[derive(Clone)]
pub struct ReignClient {
    issuer: String,
    id: String,
    oauth: OAuth,
    http: reqwest::Client,
}

#[derive(Deserialize)]
pub struct Profile {
    pub issuer: String,
    pub sub: String,
    pub username: String,
    pub display_name: String,
}

#[derive(Deserialize)]
struct Callback {
    code: Option<String>,
    state: String,
    error: Option<String>,
}

impl ReignClient {
    pub fn new(issuer: &str, id: &str) -> Result<Self> {
        let url = Url::parse(issuer)?;
        ensure!(
            url.origin().ascii_serialization() == issuer
                && (url.scheme() == "https"
                    || (url.scheme() == "http"
                        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")))),
            "请输入不带路径的 HTTPS 服务地址，本地调试可以使用回环地址"
        );
        let oauth = BasicClient::new(ClientId::new(id.to_owned()))
            .set_auth_type(AuthType::RequestBody)
            .set_auth_uri(AuthUrl::new(format!("{issuer}/oauth/authorize"))?)
            .set_device_authorization_url(DeviceAuthorizationUrl::new(format!(
                "{issuer}/oauth/device/code"
            ))?)
            .set_token_uri(TokenUrl::new(format!("{issuer}/oauth/token"))?);
        let http = reqwest::Client::builder();
        // On Android the native resolver can return EAI_NODATA for localhost
        // even when the browser reaches the local portal. Keep the original
        // OAuth origin and only resolve this reserved name to loopback.
        #[cfg(target_os = "android")]
        let http = http.resolve("localhost", ([127, 0, 0, 1], 0).into());
        let http = http
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self {
            issuer: issuer.to_string(),
            id: id.to_string(),
            oauth,
            http,
        })
    }

    /// Uses the system browser. The callback binds only to loopback, before the browser opens.
    pub async fn browser_login(
        &self,
        scopes: &[&str],
        open_url: impl FnOnce(&str) -> Result<()>,
    ) -> Result<Tokens> {
        // Cookies are shared across ports. Keep a development issuer on a
        // different host from the callback listener.
        let address = if Url::parse(&self.issuer)?.host_str() == Some("127.0.0.1") {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let listener = TcpListener::bind(address).await?;
        let authority = listener.local_addr()?.to_string();
        let client = self
            .oauth
            .clone()
            .set_redirect_uri(RedirectUrl::new(format!(
                "http://{authority}/auth/callback"
            ))?);
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state) = client
            .authorize_url(CsrfToken::new_random)
            .add_scopes(scopes.iter().map(|v| Scope::new((*v).to_owned())))
            .set_pkce_challenge(challenge)
            .url();
        let (send, recv) = oneshot::channel();
        let pending = Arc::new(Mutex::new(Some((send, verifier))));
        let http = self.http.clone();
        let callback = move |headers: HeaderMap, Query(query): Query<Callback>| {
            let valid = headers.get("host").is_some_and(|h| h == authority.as_str())
                && bool::from(query.state.as_bytes().ct_eq(state.secret().as_bytes()))
                && (query.code.is_some() != query.error.is_some());
            let exchange = valid.then(|| pending.lock().unwrap().take()).flatten();
            let http = http.clone();
            let client = client.clone();
            async move {
                let Some((send, verifier)) = exchange else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                let result = if let Some(code) = query.code {
                    client
                        .exchange_code(AuthorizationCode::new(code))
                        .set_pkce_verifier(verifier)
                        .request_async(&http)
                        .await
                        .map_err(|_| anyhow::anyhow!("授权码兑换失败，请重新登录"))
                } else {
                    Err(anyhow::anyhow!("应用未获授权"))
                };
                let message = if result.is_ok() {
                    "已登录，可以关闭此页面并返回应用。"
                } else {
                    "未完成授权，请返回应用。"
                };
                let _ = send.send(result);
                let page = include_str!("callback.html").replace("{{message}}", message);
                (
                    [
                        ("cache-control", "no-store"),
                        ("referrer-policy", "no-referrer"),
                        (
                            "content-security-policy",
                            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
                        ),
                    ],
                    Html(page),
                )
                    .into_response()
            }
        };
        let router = Router::new().route("/auth/callback", get(callback));
        let (stop, done) = oneshot::channel();
        let server = axum::serve(listener, router).with_graceful_shutdown(async {
            let _ = done.await;
        });
        let task = tokio::spawn(async move { server.await });
        open_url(url.as_str())?;
        let result = timeout(Duration::from_secs(600), recv).await;
        let _ = stop.send(());
        let _ = timeout(Duration::from_secs(2), task).await;
        result
            .context("等待浏览器授权超时")?
            .context("本地回调已关闭")?
    }

    /// For terminals without a browser. The SDK handles pending and slow_down.
    pub async fn device_login(
        &self,
        scopes: &[&str],
        show: impl FnOnce(&str, &str),
    ) -> Result<Tokens> {
        let details: StandardDeviceAuthorizationResponse = self
            .oauth
            .exchange_device_code()
            .add_scopes(scopes.iter().map(|s| Scope::new((*s).to_owned())))
            .request_async(&self.http)
            .await
            .map_err(|_| anyhow::anyhow!("设备授权申请失败"))?;
        ensure!(
            details.verification_uri().as_str() == format!("{}/device", self.issuer),
            "设备授权来源不匹配"
        );
        show(
            details.verification_uri().as_str(),
            details.user_code().secret(),
        );
        self.oauth
            .exchange_device_access_token(&details)
            .request_async(&self.http, tokio::time::sleep, None)
            .await
            .map_err(|_| anyhow::anyhow!("设备授权未完成或已过期"))
    }

    /// Refresh once per client session. Persist the returned refresh token in place of the old one.
    pub async fn refresh(&self, refresh_token: &str) -> Result<Tokens> {
        self.oauth
            .exchange_refresh_token(&RefreshToken::new(refresh_token.to_string()))
            .request_async(&self.http)
            .await
            .map_err(|_| anyhow::anyhow!("刷新失败，请重新登录"))
    }

    /// Resolve a verified OAuth issuer into its Route endpoint. Only use
    /// metadata from the issuer itself, never forward credentials across hosts.
    pub async fn route_config(&self) -> Result<route::ClientConfig> {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            route_major: u32,
            route_endpoint: String,
            route_server_name: String,
            route_ca_der: String,
            route_dial_address: Option<std::net::SocketAddr>,
            #[serde(default)]
            route_tcp_only: bool,
        }
        let metadata: Discovery = self
            .http
            .get(format!(
                "{}/.well-known/oauth-authorization-server",
                self.issuer
            ))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let host = Url::parse(&self.issuer)?
            .host_str()
            .unwrap()
            .trim_matches(['[', ']'])
            .to_owned();
        let target = Url::parse(&metadata.route_endpoint)?;
        let port = target.port().context("缺少 Route 端口")?;
        ensure!(
            metadata.issuer == self.issuer
                && metadata.route_major == 1
                && target.scheme() == "route"
                && target
                    .host_str()
                    .is_some_and(|h| h.trim_matches(['[', ']']) == host)
                && metadata.route_server_name == host
                && target.username().is_empty()
                && target.password().is_none()
                && target.query().is_none()
                && target.fragment().is_none()
                && target.path().is_empty()
                && port != 0,
            "Route 入口与受信 issuer 不匹配"
        );
        let mut roots = route::RootCertStore::empty();
        roots.add(route::CertificateDer::from(
            B64.decode(metadata.route_ca_der)?,
        ))?;
        let address = if let Some(dial) = metadata.route_dial_address {
            ensure!(
                self.issuer.starts_with("http://localhost:")
                    && host == "localhost"
                    && dial.port() != 0
                    && !dial.ip().is_unspecified(),
                "只有本机 Reign 入口能提供私有拨号地址"
            );
            dial
        } else if cfg!(target_os = "android") && host == "localhost" {
            ([127, 0, 0, 1], port).into()
        } else {
            tokio::net::lookup_host((host.as_str(), port))
                .await?
                .min_by_key(|a| a.is_ipv6())
                .context("无法解析 Route 地址")?
        };
        let mut cfg = route::ClientConfig::new(address, host, roots);
        if metadata.route_tcp_only && metadata.route_dial_address.is_some() {
            cfg.settings.paths = route::Paths::TcpTls;
        }
        Ok(cfg)
    }

    pub async fn connect(&self, tokens: &Tokens) -> Result<route::Connection> {
        let cfg = self.route_config().await?;
        Ok(cfg
            .connect(route::Credentials::new(
                "reign-access",
                tokens.access_token().secret().as_bytes(),
            ))
            .await?)
    }

    /// After refresh, renew a live Route connection without replaying any call.
    /// Only credentials from the same grant may be used on this connection.
    pub async fn reauthenticate(
        &self,
        connection: &route::Connection,
        tokens: &Tokens,
    ) -> Result<()> {
        connection
            .reauthenticate(route::Credentials::new(
                "reign-access",
                tokens.access_token().secret().as_bytes(),
            ))
            .await?;
        Ok(())
    }

    pub async fn profile(&self, tokens: &Tokens) -> Result<Profile> {
        let connection = self.connect(tokens).await?;
        let open = route::Open::new(
            "core",
            1,
            "identity.get",
            route::Mode::Unary,
            route::Codec::Json,
            route::Protection::Transport,
            5000,
        );
        let response = connection.unary(open, "{}").await?;
        connection.close();
        let user: Profile = serde_json::from_slice(&response)?;
        ensure!(user.issuer == self.issuer, "用户来源与当前账号服务不一致");
        Ok(user)
    }

    pub async fn revoke(&self, tokens: &Tokens) -> Result<()> {
        let token = tokens
            .refresh_token()
            .map(|r| r.secret())
            .unwrap_or_else(|| tokens.access_token().secret());
        self.http
            .post(format!("{}/oauth/revoke", self.issuer))
            .form(&[("client_id", &self.id), ("token", token)])
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }
}
