// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! A local browser adapter for private deployments. Only this process listens
//! for browser traffic on the administrator's machine.
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use clap::Parser;
use reign_portal::{ENDPOINTS, Endpoint, Input, Output, Profile, SCHEME, allowed_header};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// 由 Reign 生成的私有入口文件
    #[arg(long)]
    profile: PathBuf,
    /// 覆盖实际拨号地址，保留原有证书校验和服务器标识
    #[arg(long)]
    via: Option<SocketAddr>,
    /// 仅用加密 TCP，适用于不支持 UDP 的专线或端口转发
    #[arg(long)]
    tcp: bool,
}

struct Local {
    profile: Profile,
    tcp: bool,
    connection: Mutex<Option<route::Connection>>,
    uploads: Semaphore,
}

impl Local {
    async fn connect(&self) -> Result<route::Connection> {
        let mut conn = self.connection.lock().await;
        if let Some(active) = conn.as_ref().filter(|c| !c.is_closed()) {
            return Ok(active.clone());
        }
        let cfg = self.profile.config(self.tcp)?;
        let active = cfg
            .connect(route::Credentials::new(SCHEME, self.profile.key.as_bytes()))
            .await?;
        *conn = Some(active.clone());
        Ok(active)
    }

    async fn exec(&self, endpoint: &Endpoint, input: Input, payload: &[u8]) -> Result<Response> {
        let conn = self.connect().await?;
        // Never automatically replay a submitted action after a disconnection.
        let mut stream = conn
            .open_with(endpoint.open(), reign_portal::limits())
            .await?;
        reign_portal::send(&mut stream, &input, payload).await?;
        let out: Output = reign_portal::receive_meta(&mut stream).await?;
        let mut body = reign_portal::receive_body(&mut stream, reign_portal::MAX_RESPONSE).await?;
        if endpoint.operation == "portal.discovery" && out.status == 200 {
            let mut data: serde_json::Value = serde_json::from_slice(&body)?;
            ensure!(
                data["issuer"] == self.profile.issuer
                    && data["route_ca_der"] == self.profile.ca_der,
                "远端身份与入口配置不符"
            );
            // Native clients dial Route independently. No portal key goes to a browser.
            data["route_dial_address"] = self.profile.address.to_string().into();
            data["route_tcp_only"] = self.tcp.into();
            body = serde_json::to_vec(&data)?;
        }
        let mut response = Response::builder().status(out.status);
        for (key, value) in out.headers {
            ensure!(allowed_header(&key), "不允许的响应字段");
            response = response.header(key, value);
        }
        Ok(response.body(Body::from(body))?)
    }
}

fn cookie(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|s| s.trim().split_once('='))
        .find_map(|(k, v)| (k == key && v.len() == 43).then(|| v.to_owned()))
}

async fn handle(State(app): State<Arc<Local>>, request: Request) -> Response {
    let origin = &app.profile.issuer;
    let headers = request.headers();
    if headers.get(header::HOST).and_then(|x| x.to_str().ok()) != origin.strip_prefix("http://") {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    if !request.method().is_safe()
        && headers
            .get(header::ORIGIN)
            .is_some_and(|o| o != origin.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(ep) = ENDPOINTS
        .iter()
        .find(|e| e.path == request.uri().path() && e.method == request.method().as_str())
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let _permit = if ep.upload() {
        let Ok(permit) = app.uploads.try_acquire() else {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        Some(permit)
    } else {
        None
    };
    if ep.method == "POST"
        && !ep.upload()
        && !headers
            .get(header::CONTENT_TYPE)
            .and_then(|x| x.to_str().ok())
            .is_some_and(|v| v.split(';').next() == Some("application/x-www-form-urlencoded"))
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let input = Input {
        query: request.uri().query().map(str::to_owned),
        session: cookie(headers, "reign_session"),
        login: cookie(headers, "reign_login"),
        csrf: headers
            .get("x-reign-csrf")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    };
    let Ok(Ok(bytes)) = tokio::time::timeout(
        Duration::from_secs(120),
        to_bytes(request.into_body(), ep.max_body()),
    )
    .await
    else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    match app.exec(ep, input, &bytes).await {
        Ok(response) => response,
        Err(e)
            if matches!(
                e.downcast_ref::<route::Code>(),
                Some(route::Code::Forbidden | route::Code::Revoked)
            ) =>
        {
            StatusCode::FORBIDDEN.into_response()
        }
        Err(_) => (
            StatusCode::BAD_GATEWAY,
            "Route 入口暂不可用。请检查连接和设备授权，提交前请先核对原操作结果。",
        )
            .into_response(),
    }
}

#[tokio::main(worker_threads = 3)]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let meta = cli.profile.symlink_metadata().context("无法打开入口配置")?;
    ensure!(
        meta.is_file() && meta.len() <= 16384,
        "入口必须使用本机普通配置文件"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "入口文件含有设备凭据，请设置权限 600"
        );
    }
    let bytes = Zeroizing::new(std::fs::read(cli.profile)?);
    let mut profile: Profile = serde_json::from_slice(&bytes).context("入口配置格式无效")?;
    if let Some(address) = cli.via {
        profile.address = address;
    }
    let port = profile.browser_port()?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    let v6 = match TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, port)).await {
        Ok(l) => Some(l),
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => None,
        Err(e) => return Err(e.into()),
    };
    let local = Arc::new(Local {
        profile,
        tcp: cli.tcp,
        connection: Mutex::default(),
        uploads: Semaphore::new(1),
    });
    let conn = local
        .connect()
        .await
        .context("无法建立已认证的 Route 连接")?;
    println!(
        "Reign  ·  {}  ·  Route {:?} {}",
        local.profile.issuer,
        conn.peer().transport,
        conn.peer().tls_version()
    );
    let router = Router::new().fallback(handle).with_state(local);
    if let Some(v6) = v6 {
        tokio::try_join!(
            axum::serve(v6, router.clone()),
            axum::serve(listener, router)
        )?;
    } else {
        axum::serve(listener, router).await?;
    }
    Ok(())
}
