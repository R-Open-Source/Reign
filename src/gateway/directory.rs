// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Optional, independently reachable TLS/Route listener. It only serves
//! device-bound ciphertext. It never accepts business credentials or a
//! caller-supplied public key, target, trust root or signing policy.
use super::{Authority, Config, Db, Paths, Server, ServerConfig, Shared, addresses};
use crate::auth::secret;
use anyhow::{Context, Result, ensure};
use route::{
    Admission, Call, Code, Codec, Credentials, Host, Mode, Open, Peer, Principal, Protection, Role,
    SessionInfo, Stream,
    address::{AddressKind, KeyId, parse_address},
};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Semaphore, time::timeout};

#[derive(clap::Subcommand)]
pub enum Command {
    /// 立即切换入口，保留永久 ID。无需重签配对文件
    Publish {
        #[arg(long)]
        address: String,
        /// 强制更新同一地址的签发版本，例如从较旧的备份恢复后
        #[arg(long)]
        refresh: bool,
    },
    /// 为已有离线配对补登记经过独立核对的设备公钥
    Grant {
        #[arg(long, allow_hyphen_values = true)]
        device_public: String,
        #[arg(long, default_value_t = 30)]
        days: u16,
    },
    /// 停止向指定设备提供入口更新
    Revoke {
        #[arg(long, allow_hyphen_values = true)]
        device_public: String,
    },
    /// 显示永久 ID、入口修订号和设备数，不输出主机或密钥
    Status,
}

fn kid(public: &[u8; 32]) -> KeyId {
    Sha256::digest(public)[..16]
        .try_into()
        .expect("truncated SHA-256")
}

fn validate_target(uri: &str, directory: &str) -> Result<()> {
    let target = parse_address(uri)?;
    ensure!(
        matches!(target, AddressKind::Direct { .. }) && target != parse_address(directory)?,
        "业务入口必须是与目录独立的直连地址"
    );
    Ok(())
}

pub(super) async fn bind(
    cfg: &Config,
    db: &Db,
    ca: &Authority,
    endpoint: &str,
) -> Result<Option<Server>> {
    let Some(directory) = &cfg.route_directory else {
        return Ok(None);
    };
    validate_target(endpoint, directory)?;
    let mut config = ServerConfig::new(ca.directory()?);
    config.settings.paths = Paths::TcpTls;
    config.settings.limits.channels_max = 1;
    config.settings.limits.frame_max = 4096;
    config.settings.assembly_bytes = 4096;
    let server = Server::bind(cfg.directory_bind.context("缺少目录监听")?, config).await?;
    let mut tx = db.pool.begin().await?;
    addresses::lock(cfg, &mut tx).await?;
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS route_directory (
           server_id BIGINT PRIMARY KEY REFERENCES route_public_entry(server_id) ON DELETE CASCADE,
           directory TEXT NOT NULL, configured TEXT NOT NULL, target TEXT NOT NULL,
           leaf BYTEA NOT NULL, revision BIGINT NOT NULL CHECK(revision>0)
         );
         CREATE TABLE IF NOT EXISTS route_directory_devices (
           server_id BIGINT NOT NULL REFERENCES route_directory(server_id) ON DELETE CASCADE,
           kid BYTEA PRIMARY KEY CHECK(octet_length(kid)=16),
           device_public BYTEA NOT NULL CHECK(octet_length(device_public)=32),
           lifetime_days INT NOT NULL CHECK(lifetime_days BETWEEN 1 AND 365),
           revision BIGINT NOT NULL, version BIGINT NOT NULL,
           envelope TEXT NOT NULL, refresh_after BIGINT NOT NULL
         );",
    )
    .execute(&mut *tx)
    .await?;
    // A publish command survives restart until the deployment configuration
    // changes. A new leaf also invalidates cached envelopes, even at the same URI.
    sqlx::query(
        "INSERT INTO route_directory AS d(server_id,directory,configured,target,leaf,revision)
         SELECT server_id,$1,$2,$2,leaf,1 FROM route_public_entry WHERE server_id=1
         ON CONFLICT(server_id) DO UPDATE SET
           directory=EXCLUDED.directory,
           target=CASE WHEN d.configured<>EXCLUDED.configured THEN EXCLUDED.target ELSE d.target END,
           configured=EXCLUDED.configured,leaf=EXCLUDED.leaf,
           revision=d.revision + CASE WHEN d.configured<>EXCLUDED.configured OR d.leaf<>EXCLUDED.leaf THEN 1 ELSE 0 END"
    ).bind(directory).bind(endpoint).execute(&mut *tx).await?;
    let (target, _) = location(cfg, &mut tx).await?;
    validate_target(&target, directory)?;
    tx.commit().await?;
    Ok(Some(server))
}

async fn location(cfg: &Config, tx: &mut PgConnection) -> Result<(String, i64)> {
    let directory = cfg.route_directory.as_ref().context("尚未启用在线目录")?;
    sqlx::query_as("SELECT target,revision FROM route_directory WHERE server_id=1 AND directory=$1")
        .bind(directory)
        .fetch_optional(tx)
        .await?
        .context("目录尚未以当前配置启动")
}

/// Administrative display only. Before the first startup there is no
/// published entry. A live publication can supersede the configured URI.
pub async fn published(cfg: &Config, db: &Db) -> Result<Option<String>> {
    if cfg.route_directory.is_some() {
        let mut conn = db.pool.acquire().await?;
        let initialized: bool =
            sqlx::query_scalar("SELECT to_regclass('route_directory') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if initialized {
            return Ok(Some(location(cfg, &mut conn).await?.0));
        }
    }
    Ok(cfg.route_public.clone())
}

pub(super) async fn register(
    cfg: &Config,
    tx: &mut PgConnection,
    public: &[u8; 32],
    requested: Option<&str>,
    days: u16,
) -> Result<addresses::Signed> {
    let (target, revision) = location(cfg, tx).await?;
    if let Some(uri) = requested {
        ensure!(
            parse_address(uri)? == parse_address(&target)?,
            "地址与在线目录不一致，请先执行 route-directory publish"
        );
    }
    let signed = addresses::issue(cfg, tx, public, &target, days).await?;
    let now = chrono::Utc::now().timestamp();
    let refresh = now + ((signed.valid_until - now) * 2 / 3);
    sqlx::query(
        "INSERT INTO route_directory_devices(server_id,kid,device_public,lifetime_days,revision,version,envelope,refresh_after)
         VALUES(1,$1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT(kid) DO UPDATE SET device_public=EXCLUDED.device_public,
          lifetime_days=EXCLUDED.lifetime_days,revision=EXCLUDED.revision,
          version=EXCLUDED.version,envelope=EXCLUDED.envelope,refresh_after=EXCLUDED.refresh_after"
    ).bind(kid(public).as_slice()).bind(public.as_slice()).bind(i32::from(days))
      .bind(revision).bind(signed.version).bind(&signed.issued.address).bind(refresh)
      .execute(tx).await?;
    Ok(signed)
}

pub async fn manage(cfg: &Config, db: &Db, command: Command) -> Result<()> {
    let uri = cfg.route_directory.as_deref().context("尚未启用在线目录")?;
    let mut tx = db.pool.begin().await?;
    addresses::lock(cfg, &mut tx).await?;
    let (current, _) = location(cfg, &mut tx).await?;
    match command {
        Command::Publish { address, refresh } => {
            validate_target(&address, uri)?;
            if refresh || parse_address(&current)? != parse_address(&address)? {
                sqlx::query(
                    "UPDATE route_directory SET target=$1,revision=revision+1 WHERE server_id=1",
                )
                .bind(address)
                .execute(&mut *tx)
                .await?;
            }
        }
        Command::Grant {
            device_public,
            days,
        } => {
            register(
                cfg,
                &mut tx,
                &addresses::device_key(&device_public)?,
                None,
                days,
            )
            .await?;
        }
        Command::Revoke { device_public } => {
            let public = addresses::device_key(&device_public)?;
            let result = sqlx::query(
                "DELETE FROM route_directory_devices WHERE kid=$1 AND device_public=$2",
            )
            .bind(kid(&public).as_slice())
            .bind(public.as_slice())
            .execute(&mut *tx)
            .await?;
            ensure!(result.rows_affected() == 1, "设备未登记");
        }
        Command::Status => {}
    }
    let (id, revision, count): (String, i64, i64) = sqlx::query_as(
        "SELECT e.endpoint_id,d.revision,(SELECT count(*) FROM route_directory_devices)
         FROM route_directory d JOIN route_public_entry e USING(server_id) WHERE d.server_id=1",
    )
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    println!("route://id/{id}\nRevision {revision}\nDevices {count}");
    Ok(())
}

// The hot path is one indexed read. Refreshes are serialized with publication
// and revocation. A concurrent miss rechecks the cache under the same lock.
const READ: &str = "SELECT r.device_public,r.lifetime_days,
    CASE WHEN r.revision=d.revision AND r.refresh_after>floor(extract(epoch from clock_timestamp()))
         THEN r.envelope ELSE NULL END
    FROM route_directory_devices r JOIN route_directory d USING(server_id)
    JOIN route_public_entry e USING(server_id) WHERE r.kid=$1 AND e.endpoint_id=$2";
type Record = (Vec<u8>, i32, Option<String>);

async fn lookup(app: &Shared, key: KeyId, id: &str) -> route::Result<String> {
    let failure = |_: sqlx::Error| Code::Unavailable;
    let (_, _, cached): Record = sqlx::query_as(READ)
        .bind(key.as_slice())
        .bind(id)
        .fetch_optional(&app.db.pool)
        .await
        .map_err(failure)?
        .ok_or(Code::NotFound)?;
    if let Some(value) = cached {
        return Ok(value);
    }
    let mut tx = app.db.pool.begin().await.map_err(failure)?;
    addresses::lock(&app.cfg, &mut tx)
        .await
        .map_err(|_| Code::Unavailable)?;
    let (key, days, cached): Record = sqlx::query_as(READ)
        .bind(key.as_slice())
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(failure)?
        .ok_or(Code::NotFound)?;
    let result = if let Some(value) = cached {
        value
    } else {
        let public = key.try_into().map_err(|_| Code::Internal)?;
        register(
            &app.cfg,
            &mut tx,
            &public,
            None,
            days.try_into().map_err(|_| Code::Internal)?,
        )
        .await
        .map_err(|_| Code::Unavailable)?
        .issued
        .address
    };
    tx.commit().await.map_err(failure)?;
    Ok(result)
}

struct DirectoryHost {
    app: Shared,
    once: AtomicBool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    id: String,
}

#[route::async_trait]
impl Host for DirectoryHost {
    async fn authenticate(
        &self,
        peer: &Peer,
        role: Role,
        c: &Credentials,
        old: Option<&Principal>,
    ) -> route::Result<Principal> {
        // The key ID is a public selector, never proof of account or device
        // ownership. Only the registered private key can open the response.
        if role != Role::Client || old.is_some() || c.scheme != "route-directory-v1" {
            return Err(Code::Unauthenticated);
        }
        if !self
            .app
            .limits
            .allow(format!("directory:{}", peer.address.ip()), 240, 60)
        {
            return Err(Code::Busy);
        }
        let key: KeyId = c
            .proof
            .as_slice()
            .try_into()
            .map_err(|_| Code::Unauthenticated)?;
        let mut principal = Principal::new(secret(), secret(), 8_000);
        principal.claims = Some(Arc::new(key));
        Ok(principal)
    }

    async fn authorize(&self, session: &SessionInfo, o: &Open) -> route::Result<Admission> {
        if session.role != Role::Client
            || o.service_id != "directory"
            || o.api_major != 1
            || o.operation != "resolve"
            || o.mode != Mode::Unary
            || o.codec != Codec::Json
            || o.protection != Protection::Transport
            || o.context.is_some()
            || o.space_hint.is_some()
            || o.idempotency_key.is_some()
            || self.once.swap(true, Ordering::AcqRel)
        {
            return Err(Code::Forbidden);
        }
        let mut a = Admission::new(secret(), o.budget_ms.min(4_000));
        a.limits.message_max = 4_096;
        Ok(a)
    }

    async fn dispatch(&self, call: Call, stream: &mut Stream) -> route::Result<()> {
        let key = call
            .session
            .principal
            .as_ref()
            .and_then(|p| p.claims.as_ref())
            .and_then(|v| v.downcast_ref::<KeyId>())
            .ok_or(Code::Forbidden)?;
        let body = stream.recv().await?.ok_or(Code::InvalidArgument)?;
        if body.len() > 128 || stream.recv().await?.is_some() {
            return Err(Code::InvalidArgument);
        }
        let Query { id } = serde_json::from_slice(&body).map_err(|_| Code::InvalidArgument)?;
        if !(16..=64).contains(&id.len())
            || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(Code::InvalidArgument);
        }
        let address = lookup(&self.app, *key, &id).await?;
        let response = serde_json::json!({"id":id,"address":address});
        stream.send(response.to_string()).await
    }
}

pub async fn listen(app: Shared, server: Server) {
    let slots = Arc::new(Semaphore::new(64));
    loop {
        let incoming = tokio::select! {
            _=app.shutdown.cancelled()=>return,
            result=server.accept()=>match result{
                Ok(i)=>i,Err(_)=>{app.gateway.healthy.store(false,Ordering::Release);app.shutdown.cancel();return;}
            }
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let host = Arc::new(DirectoryHost {
                app: app.clone(),
                once: AtomicBool::new(false),
            });
            if let Ok(Ok(c)) = timeout(Duration::from_secs(6), incoming.authenticate(host)).await {
                tokio::select! {_=app.shutdown.cancelled()=>{},_=c.closed()=>{},_=tokio::time::sleep(Duration::from_secs(8))=>{}}
                c.close();
            }
        });
    }
}
