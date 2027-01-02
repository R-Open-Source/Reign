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
mod objects;
mod postgres;
mod qr;
mod setup;
mod web;

use anyhow::{Result, ensure};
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
    /// 为尚未初始化的实例签发一次性网页设置码，15 分钟有效
    SetupCode,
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
    /// 导入离线迁移工具导出的旧实例，需要全新的数据库和卷
    ImportLegacy {
        #[arg(long)]
        input: PathBuf,
    },
    /// 显示原生登录的服务器证书指纹，不含任何密钥
    RouteInfo {
        /// 提供给局域网客户端的实际地址，例如 192.168.1.10:8788
        #[arg(long)]
        address: Option<String>,
        /// text 保留分项输出，link 为完整链接，png 输出二维码文件
        #[arg(long, value_enum, default_value_t = qr::Format::Text)]
        format: qr::Format,
    },
    /// 向已核验的设备公钥签发 Route 配置，标准输出重定向至配对文件
    RouteInvite {
        /// 可从客户端访问的直连地址，例如 route://edge.example.com:16888
        #[arg(long)]
        address: Option<String>,
        /// 设备 X25519 公钥，使用无填充 Base64url
        #[arg(long, allow_hyphen_values = true)]
        device_public: String,
        /// 单份配置的有效天数。在线设备在撤销前可以续签
        #[arg(long, default_value_t = 30)]
        days: u16,
        /// 仅签发离线文件，不登记设备或启用目录查询
        #[arg(long)]
        offline: bool,
        /// link 和 png 仅用于设备专属的离线配对，默认输出原有 JSON 配置
        #[arg(long, value_enum, default_value_t = qr::Format::Text)]
        format: qr::Format,
    },
    /// 管理在线入口目录的发布地址和已登记设备
    RouteDirectory {
        #[command(subcommand)]
        command: gateway::directory::Command,
    },
    /// 测试私有 S3 桶的写入、回读和删除
    StorageCheck,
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
    objects: objects::Objects,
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
    setup_pending: std::sync::atomic::AtomicBool,
    native_slots: Arc<Semaphore>,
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
    let exclusive = matches!(
        args.action,
        Action::Backup { .. }
            | Action::Restore { .. }
            | Action::ImportLegacy { .. }
            | Action::Init { .. }
    );
    let serving = matches!(args.action, Action::Serve);
    let _locks = archive::lock(&cfg, exclusive, serving)?;
    let db = Db::connect().await?;
    let guard = db.guard(exclusive, serving).await?;
    match &args.action {
        Action::Init { username } => {
            setup::initialize(&cfg, &db, Some(username)).await?;
            println!("已创建管理员 {username}");
            return Ok(());
        }
        Action::Serve if !cfg.state_dir.join("volume.id").try_exists()? && db.empty().await? => {
            setup::initialize(&cfg, &db, None).await?;
        }
        Action::Restore { input } => return archive::restore(&cfg, &db, input).await,
        Action::ImportLegacy { input } => return archive::legacy::import(&cfg, &db, input).await,
        _ => {}
    }
    let storage = db.check_volume(&cfg).await?;
    match args.action {
        Action::SetupCode => setup::issue_code(&db).await,
        Action::Backup { output } => {
            ensure!(!setup::pending(&db).await?, "请先完成管理员设置再备份");
            archive::backup(&cfg, &db, &storage, &output).await
        }
        Action::ResetPassword { username } => {
            ensure!(valid_username(&username), "无效用户名");
            let hash = password_hash(&read_password()?).map_err(cli_error)?;
            let mut tx = db.pool.begin().await?;
            let result =
                sqlx::query("UPDATE users SET password_hash=$1 WHERE lower(username)=lower($2)")
                    .bind(hash)
                    .bind(&username)
                    .execute(&mut *tx)
                    .await?;
            ensure!(result.rows_affected() == 1, "指定的用户不存在。");
            audit::record(
                &mut tx,
                "cli",
                "reign",
                "account.reset",
                "success",
                &username,
            )
            .await?;
            tx.commit().await?;
            println!("账号 {username} 已更新");
            Ok(())
        }
        Action::StorageCheck => {
            objects::Objects::load(&db, &storage, &cfg.data_dir())
                .await?
                .check()
                .await?;
            println!("S3 写入、读取和删除均正常");
            Ok(())
        }
        Action::RouteInvite {
            address,
            device_public,
            days,
            offline,
            format,
        } => {
            gateway::addresses::invite(
                &cfg,
                &db,
                &device_public,
                address.as_deref(),
                days,
                offline,
                format,
            )
            .await
        }
        Action::RouteDirectory { command } => gateway::directory::manage(&cfg, &db, command).await,
        Action::RouteInfo { address, format } => {
            let pin = gateway::fingerprint(&cfg, &db).await?;
            let endpoint = if let Some(address) = address {
                let raw = if address.starts_with("route://") {
                    address
                } else {
                    format!("route://{address}")
                };
                reign_link::direct_address(&raw)?
            } else if let Some(uri) = gateway::directory::published(&cfg, &db).await? {
                uri
            } else {
                let name = cfg.server_name();
                let host = if name.contains(':') {
                    format!("[{name}]")
                } else {
                    name
                };
                format!(
                    "route://{host}:{}",
                    cfg.route_port.unwrap_or(cfg.route_bind.port())
                )
            };
            if format == qr::Format::Text {
                println!("{endpoint}\nSHA-256 {pin}");
                Ok(())
            } else {
                format.write_link(&reign_link::ServerLink::new(&endpoint, &pin)?.to_string())
            }
        }
        Action::PortalCreate {
            name,
            address,
            management,
        } => gateway::portal::create(&cfg, &db, name, address, management).await,
        Action::PortalRevoke { name } => gateway::portal::revoke(&db, name).await,
        Action::PortalList => gateway::portal::list(&db).await,
        Action::Serve => serve(cfg, db, storage, guard).await,
        Action::Check
        | Action::Health
        | Action::Init { .. }
        | Action::ImportLegacy { .. }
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

async fn serve(cfg: Config, db: Db, storage: String, mut guard: sqlx::PgConnection) -> Result<()> {
    oauth::activity::prepare(&db).await?;
    objects::storage::prepare(&db).await?;
    let modules = modules::load(&cfg.module_dir)?;
    let listener = TcpListener::bind(cfg.bind).await?;
    let managed = manager::Manager::load(&cfg, &db).await?;
    ensure!(
        !modules.keys().any(|id| managed.reserved(id)),
        "受管服务与 Wasm 模块 ID 冲突"
    );
    let (gateway, public, private, directory) = gateway::Gateway::bind(&cfg, &db).await?;
    let objects = objects::Objects::load(&db, &storage, &managed.root).await?;
    objects.gc(true).await?;
    let logs = journal::Journal::open(&db, &managed.views()).await?;
    logs.send(journal::Origin::host().line("host", reign_package::Level::Info, "Reign 已启动"));
    let pending = setup::prepare(&db).await?;
    if pending {
        println!("首次使用请运行 reign setup-code，在管理入口创建首位管理员。");
    }
    let state = Arc::new(App {
        objects,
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
        setup_pending: pending.into(),
        native_slots: Arc::new(Semaphore::new(64)),
        reload_slot: Semaphore::new(1),
    });
    let stop_on_lock_loss = state.shutdown.clone();
    tokio::spawn(async move {
        use sqlx::Connection;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if !matches!(
                tokio::time::timeout(Duration::from_secs(5), guard.ping()).await,
                Ok(Ok(()))
            ) {
                eprintln!("PostgreSQL 实例锁连接已丢失，正在停服");
                stop_on_lock_loss.cancel();
                break;
            }
        }
    });
    let router = account_router(state.clone());
    tokio::spawn(gateway::listen(state.clone(), public, false));
    tokio::spawn(gateway::listen(state.clone(), private, true));
    if let Some(directory) = directory {
        tokio::spawn(gateway::directory::listen(state.clone(), directory));
    }
    let supervisor = tokio::spawn(manager::Manager::supervise(state.clone()));
    let db = state.db.clone();
    let objects = state.objects.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            if objects.gc(false).await.is_err() {
                eprintln!("S3 待回收对象清理失败");
            }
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
    sqlx::query("SELECT 1").execute(&app.db.pool).await?;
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
    let path = req.uri().path();
    let connect_page = matches!(path, "/admin/connect" | "/admin/connect/invite");
    let show_setup = app.setup_pending.load(std::sync::atomic::Ordering::Acquire)
        && req.method() == axum::http::Method::GET
        && (matches!(path, "/" | "/login")
            || (path.starts_with("/admin/") && path != "/admin/setup"));
    let mut res = if show_setup {
        axum::response::Redirect::to("/admin/setup").into_response()
    } else {
        next.run(req).await
    };
    let headers = res.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
        ("referrer-policy", "strict-origin"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        (
            "content-security-policy",
            if connect_page {
                "default-src 'none'; style-src 'self'; img-src 'self' data:; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
            } else {
                "default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
            },
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    res
}
