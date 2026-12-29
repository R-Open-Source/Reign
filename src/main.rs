// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

mod archive;
mod audit;
mod auth;
mod config;
mod db;
mod error;
mod gateway;
mod journal;
mod manager;
mod modules;
mod oauth;
mod web;

use anyhow::{Result, bail, ensure};
use auth::{Limits, password_hash, secret, valid_username};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{
        HeaderValue, StatusCode,
        header::{HOST, ORIGIN},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use clap::{Parser, Subcommand};
use config::Config;
use db::Db;
use error::Error;
use modules::Registry;
use rusqlite::params;
use serde_json::json;
use std::{
    io::{self, IsTerminal},
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[arg(short, long, default_value = "reign.toml", global = true)]
    config: PathBuf,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// 创建首位管理员，交互输入密码或从标准输入读取一行
    Init {
        #[arg(default_value = "admin")]
        username: String,
    },
    /// 重置已有用户的密码并注销全部登录
    ResetPassword { username: String },
    /// 为本地浏览器创建设备入口，输出须写入私有文件
    PortalCreate {
        name: String,
        #[arg(long)]
        address: std::net::SocketAddr,
        /// 允许访问管理页面，仍需登录管理员账号
        #[arg(long)]
        management: bool,
    },
    /// 列出入口设备，不显示密钥
    PortalList,
    /// 禁用指定设备的入口和当前连接
    PortalRevoke { name: String },
    /// 停服后将账号、服务、配置、审计与恢复点备份到新目录
    Backup {
        #[arg(long)]
        output: PathBuf,
    },
    /// 校验离线备份，不修改原卷
    VerifyBackup {
        #[arg(long)]
        input: PathBuf,
    },
    /// 将离线备份恢复到未初始化的数据卷并撤销旧登录及设备入口
    Restore {
        #[arg(long)]
        input: PathBuf,
    },
    /// 检查配置和所有模块，不打开数据库
    Check,
    /// 检查运行中的 HTTP 服务和数据库
    Health,
    /// 启动 Reign
    Serve,
}

struct App {
    managed: manager::Manager,
    logs: journal::Journal,
    audit_reader: Db,
    gateway: gateway::Gateway,
    shutdown: route::CancellationToken,
    cfg: Config,
    db: Db,
    dummy_hash: String,
    limits: Limits,
    modules: RwLock<Arc<Registry>>,
    password_slots: Arc<Semaphore>,
    module_slots: Arc<Semaphore>,
    portal_upload: Semaphore,
    reload_slot: Semaphore,
}
type Shared = Arc<App>;

fn read_password() -> Result<String> {
    if io::stdin().is_terminal() {
        let password = rpassword::prompt_password("输入新密码（至少 12 个字符） ")?;
        ensure!(
            password == rpassword::prompt_password("再次输入密码 ")?,
            "两次密码不一致"
        );
        Ok(password)
    } else {
        let mut password = String::new();
        io::stdin().read_line(&mut password)?;
        Ok(password.trim_end_matches(['\n', '\r']).to_string())
    }
}

fn cli_error(e: Error) -> anyhow::Error {
    match e {
        Error::Internal(err) => err,
        Error::Page(_, msg) => anyhow::anyhow!(msg),
        _ => anyhow::anyhow!("操作失败"),
    }
}

#[tokio::main(worker_threads = 4)]
async fn main() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = Cli::parse();
    let cfg = Config::load(&args.config)?;
    if matches!(args.action, Action::Health) {
        use std::{
            io::{BufRead, BufReader, Write},
            net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpStream},
        };
        let mut addr = cfg.bind;
        if addr.ip().is_unspecified() {
            addr.set_ip(if addr.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            });
        }
        let timeout = Duration::from_secs(3);
        let mut conn = TcpStream::connect_timeout(&addr, timeout)?;
        conn.set_read_timeout(Some(timeout))?;
        conn.set_write_timeout(Some(timeout))?;
        write!(
            conn,
            "GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )?;
        let mut status = String::new();
        BufReader::new(conn).read_line(&mut status)?;
        ensure!(status.starts_with("HTTP/1.1 200 "), "服务未就绪");
        println!("ok");
        return Ok(());
    }
    if matches!(args.action, Action::Check) {
        let modules = modules::load(&cfg.module_dir)?;
        println!(
            "配置有效，{} 个客户端，{} 个模块",
            cfg.clients.len(),
            modules.len()
        );
        return Ok(());
    }
    if let Action::VerifyBackup { input } = &args.action {
        return archive::verify(&cfg, input);
    }
    let _locks = archive::lock(
        &cfg,
        matches!(args.action, Action::Backup { .. } | Action::Restore { .. }),
        matches!(args.action, Action::Serve),
    )?;
    match &args.action {
        Action::Backup { output } => return archive::backup(&cfg, output),
        Action::Restore { input } => return archive::restore(&cfg, input),
        _ => {}
    }
    archive::check_volume(&cfg)?;
    let db = Db::open(&cfg.database)?;
    let initialized = db
        .run(|conn| {
            Ok(
                conn.query_row("SELECT EXISTS(SELECT 1 FROM users)", [], |r| {
                    r.get::<_, bool>(0)
                })?,
            )
        })
        .await
        .map_err(cli_error)?;
    match args.action {
        Action::Init { .. } if initialized => bail!("已初始化，请登录管理已有用户"),
        Action::Init { ref username } | Action::ResetPassword { ref username } => {
            ensure!(
                valid_username(username),
                "用户名需为 3 至 48 位英文字母、数字、点、横线或下划线"
            );
            let hash = password_hash(&read_password()?).map_err(cli_error)?;
            let name = username.clone();
            let init = matches!(args.action, Action::Init { .. });
            db.write(move |tx| {
                let count = if init {
                    tx.execute(
                        "INSERT INTO users(id,username,display_name,password_hash,admin) SELECT
             ?1,?2,?2,?3,1 WHERE NOT EXISTS(SELECT 1 FROM users)",
                        params![secret(), name, hash],
                    )?
                } else {
                    tx.execute(
                        "UPDATE users SET password_hash=?1 WHERE username=?2",
                        params![hash, name],
                    )?
                };
                if count == 0 {
                    return Err(Error::bad("已初始化或指定的用户不存在。"));
                }
                audit::record(
                    tx,
                    "cli",
                    "reign",
                    if init {
                        "account.init"
                    } else {
                        "account.reset"
                    },
                    "success",
                    &name,
                )?;
                Ok(())
            })
            .await
            .map_err(cli_error)?;
            println!("账号 {username} 已更新");
            Ok(())
        }
        Action::PortalCreate {
            name,
            address,
            management,
        } => {
            ensure!(initialized, "请先创建首位管理员");
            gateway::portal::create(&cfg, &db, name, address, management).await
        }
        Action::PortalRevoke { name } => gateway::portal::revoke(&db, name).await,
        Action::PortalList => gateway::portal::list(&db).await,
        Action::Serve => {
            ensure!(initialized, "请先运行 reign init 创建首位管理员");
            serve(cfg, db).await
        }
        Action::Check
        | Action::Health
        | Action::Backup { .. }
        | Action::Restore { .. }
        | Action::VerifyBackup { .. } => unreachable!(),
    }
}

fn account_router(state: Shared) -> Router {
    Router::new()
        .route("/health", get(health))
        .merge(web::router())
        .merge(oauth::router())
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), security))
        .with_state(state)
}

async fn serve(cfg: Config, db: Db) -> Result<()> {
    let modules = modules::load(&cfg.module_dir)?;
    let listener = TcpListener::bind(cfg.bind).await?;
    let managed = manager::Manager::load(&cfg, &db).await?;
    ensure!(
        !modules.keys().any(|id| managed.reserved(id)),
        "受管服务与 Wasm 模块 ID 冲突"
    );
    let (gateway, public, private) = gateway::Gateway::bind(&cfg, &db).await?;
    let logs = journal::Journal::open(&managed.root, &db, &managed.views()).await?;
    logs.send(journal::Origin::host().line("host", reign_package::Level::Info, "Reign 已启动"));
    let state = Arc::new(App {
        audit_reader: Db::reader(&cfg.database)?,
        logs,
        managed,
        gateway,
        shutdown: route::CancellationToken::new(),
        cfg,
        db,
        modules: RwLock::new(Arc::new(modules)),
        dummy_hash: password_hash(&secret()).map_err(cli_error)?,
        limits: Limits::default(),
        password_slots: Arc::new(Semaphore::new(4)),
        module_slots: Arc::new(Semaphore::new(8)),
        portal_upload: Semaphore::new(1),
        reload_slot: Semaphore::new(1),
    });
    let router = account_router(state.clone());
    tokio::spawn(gateway::listen(state.clone(), public, false));
    tokio::spawn(gateway::listen(state.clone(), private, true));
    let supervisor = tokio::spawn(manager::Manager::supervise(state.clone()));
    let db = state.db.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            if let Err(e) = db.cleanup().await {
                eprintln!("清理过期记录失败 {}", cli_error(e));
            }
        }
    });
    println!(
        "Reign {}  ·  {}  ·  {} 个模块",
        env!("CARGO_PKG_VERSION"),
        state.cfg.issuer,
        state.registry().len()
    );
    println!(
        "Route · {} · {}",
        state.gateway.endpoint,
        reign_package::platform()
    );
    let stop = state.shutdown.clone();
    let server = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        tokio::select! {_=shutdown()=>stop.cancel(),_=stop.cancelled()=>{}}
    })
    .await;
    state.shutdown.cancel();
    supervisor.await?;
    state.logs.send(journal::Origin::host().line(
        "host",
        reign_package::Level::Info,
        "Reign 已停止",
    ));
    state.logs.flush().await;
    server?;
    ensure!(state.gateway.healthy(), "Route 服务异常退出");
    Ok(())
}

async fn shutdown() {
    #[cfg(unix)]
    {
        let mut term =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
        tokio::select! { _=term.recv()=>(), _=tokio::signal::ctrl_c()=>() }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn health(State(app): State<Shared>) -> error::Result<Json<serde_json::Value>> {
    app.db
        .run(|c| {
            c.query_row("SELECT 1", [], |_| Ok(()))?;
            Ok(())
        })
        .await?;
    if !app.gateway.healthy() {
        return Err(Error::Api(
            StatusCode::SERVICE_UNAVAILABLE,
            "route_unavailable",
        ));
    }
    Ok(Json(json!({"status":"ok"})))
}

async fn security(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let issuer = &app.cfg.issuer;
    let host = issuer.split_once("://").unwrap().1;
    if req.uri().path() != "/health"
        && req.headers().get(HOST).and_then(|v| v.to_str().ok()) != Some(host)
    {
        return StatusCode::MISDIRECTED_REQUEST.into_response();
    }
    if !req.method().is_safe()
        && req
            .headers()
            .get(ORIGIN)
            .is_some_and(|origin| origin != issuer.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
        ("referrer-policy", "strict-origin"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            "default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    res
}
