// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Device-specific Route pairing. The server retains its public listener leaf
//! across restarts. Private service listeners still use ephemeral identities.
use super::{Authority, B64, Config, Db};
use anyhow::{Context, Result, ensure};
use base64::Engine;
use route::{Identity, Paths, PrivateKeyDer, address::*};
use std::io::IsTerminal;
use zeroize::Zeroizing;

const SERVER: &str = "route.reign.invalid";
const DAY: i64 = 86400;

pub(super) async fn listener(cfg: &Config, db: &Db, ca: &Authority) -> Result<Identity> {
    let mut tx = db.pool.begin().await?;
    // Serialize the first boot, certificate renewal and administrative issuance.
    sqlx::query("SELECT id FROM server_identity WHERE id=1 FOR UPDATE")
        .fetch_one(&mut *tx)
        .await?;
    // Additive migration for existing pre.1 volumes and restored databases.
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS route_public_entry (
        server_id BIGINT PRIMARY KEY REFERENCES server_identity(id) ON DELETE CASCADE,
        server_name TEXT NOT NULL, leaf BYTEA NOT NULL, leaf_pkcs8 BYTEA NOT NULL,
        expires BIGINT NOT NULL, endpoint_id TEXT NOT NULL,
        signing_pkcs8 BYTEA NOT NULL, version BIGINT NOT NULL CHECK(version >= 0)
    )",
    )
    .execute(&mut *tx)
    .await?;
    let now = chrono::Utc::now().timestamp();
    let name = cfg.server_name();
    let row: Option<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT leaf,leaf_pkcs8 FROM route_public_entry
         WHERE server_id=1 AND server_name=$1 AND expires>$2",
    )
    .bind(&name)
    .bind(now + DAY)
    .fetch_optional(&mut *tx)
    .await?;
    let identity = if let Some((leaf, pkcs8)) = row {
        Identity {
            chain: vec![leaf.into()],
            key: PrivateKeyDer::Pkcs8(pkcs8.into()),
        }
    } else {
        let identity = ca.issue(&name, false)?;
        let renewed = sqlx::query(
            "UPDATE route_public_entry SET server_name=$1,
            leaf=$2,leaf_pkcs8=$3,expires=$4 WHERE server_id=1",
        )
        .bind(&name)
        .bind(identity.chain[0].as_ref())
        .bind(identity.key.secret_der())
        .bind(now + 365 * DAY)
        .execute(&mut *tx)
        .await?;
        if renewed.rows_affected() == 0 {
            let signer = generate_issuer_key().await?;
            let id = new_endpoint_id().await?;
            sqlx::query(
                "INSERT INTO route_public_entry
                (server_id,server_name,leaf,leaf_pkcs8,expires,endpoint_id,signing_pkcs8,version)
                VALUES(1,$1,$2,$3,$4,$5,$6,0)",
            )
            .bind(&name)
            .bind(identity.chain[0].as_ref())
            .bind(identity.key.secret_der())
            .bind(now + 365 * DAY)
            .bind(id)
            .bind(signer.secret.as_slice())
            .execute(&mut *tx)
            .await?;
        }
        identity
    };
    tx.commit().await?;
    Ok(identity)
}

pub(super) struct Signed {
    pub id: String,
    pub version: i64,
    pub valid_until: i64,
    pub issued: IssuedAddress,
}

pub(crate) fn device_key(encoded: &str) -> Result<[u8; 32]> {
    B64.decode(encoded)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("无效的设备公钥"))
}

pub(crate) async fn device_link(
    cfg: &Config,
    tx: &mut sqlx::PgConnection,
    public: &[u8; 32],
    target: &str,
    days: u16,
) -> Result<(reign_link::DeviceLink, i64)> {
    let root = lock(cfg, tx).await?;
    let signed = issue(cfg, tx, public, target, days).await?;
    let link = reign_link::DeviceLink::new(
        &signed.issued.address,
        &signed.id,
        &signed.issued.issuer_public,
        &root,
    )?;
    Ok((link, signed.valid_until))
}

pub(super) async fn lock(cfg: &Config, tx: &mut sqlx::PgConnection) -> Result<Vec<u8>> {
    sqlx::query_scalar("SELECT ca_der FROM server_identity WHERE id=1 AND issuer=$1 FOR UPDATE")
        .bind(&cfg.issuer)
        .fetch_optional(tx)
        .await?
        .context("请先启动配置一致的 Reign 服务")
}

pub(super) async fn issue(
    cfg: &Config,
    tx: &mut sqlx::PgConnection,
    public: &[u8; 32],
    target: &str,
    days: u16,
) -> Result<Signed> {
    ensure!((1..=365).contains(&days), "地址有效期须为 1 至 365 天");
    ensure!(
        matches!(parse_address(target)?, AddressKind::Direct { .. }),
        "请提供直连 Route 地址"
    );
    let now = chrono::Utc::now();
    let (id, version, expires, leaf, key): (String, i64, i64, Vec<u8>, Vec<u8>) = sqlx::query_as(
        "UPDATE route_public_entry SET version=GREATEST(version+1,$1)
         WHERE server_id=1 AND server_name=$2 AND expires>$3
         RETURNING endpoint_id,version,expires,leaf,signing_pkcs8",
    )
    .bind(now.timestamp_millis())
    .bind(cfg.server_name())
    .bind(now.timestamp() + 60)
    .fetch_optional(&mut *tx)
    .await?
    .context("请先以当前配置启动新版 Reign 并确认证书有效")?;
    let key = Zeroizing::new(key);
    let valid_until = expires.min(now.timestamp() + i64::from(days) * DAY);
    let issued = EndpointConfig {
        id: &id,
        target,
        server_name: Some(SERVER),
        paths: Paths::PreferQuic,
        version: version.try_into()?,
        expires_at: valid_until.try_into()?,
        leaf: &leaf,
    }
    .issue(&key, public)
    .await?;

    Ok(Signed {
        id,
        version,
        valid_until,
        issued,
    })
}

pub async fn invite(
    cfg: &Config,
    db: &Db,
    device: &str,
    address: Option<&str>,
    days: u16,
    offline: bool,
    format: crate::qr::Format,
) -> Result<()> {
    ensure!(
        format == crate::qr::Format::Link || !std::io::stdout().is_terminal(),
        "请将配对配置重定向到独立文件"
    );
    ensure!(
        format == crate::qr::Format::Text || offline || cfg.route_directory.is_none(),
        "专属二维码使用离线密文，请明确指定 --offline。在线目录继续使用配对文件。"
    );
    let public = device_key(device)?;
    let mut tx = db.pool.begin().await?;
    let root = lock(cfg, &mut tx).await?;
    let directory = cfg.route_directory.as_deref().filter(|_| !offline);
    let signed = if directory.is_some() {
        super::directory::register(cfg, &mut tx, &public, address, days).await?
    } else {
        let target = address
            .or(cfg.route_public.as_deref())
            .context("离线签发请指定 --address")?;
        issue(cfg, &mut tx, &public, target, days).await?
    };
    let Signed {
        id,
        valid_until,
        issued,
        ..
    } = signed;
    let pin = reign_link::pairing_fingerprint(&root, &issued.issuer_public, &id, directory);
    if format != crate::qr::Format::Text {
        let link = reign_link::DeviceLink::new(&issued.address, &id, &issued.issuer_public, &root)?;
        tx.commit().await?;
        eprintln!("route://id/{id}\nPairing SHA-256 {pin}\nExpires {valid_until}");
        return format.write_link(&link.to_string());
    }
    tx.commit().await?;
    let mut offer = serde_json::json!({"format":1,"id":id,"ca_der":B64.encode(root),
        "issuer_public":B64.encode(issued.issuer_public),"address":issued.address});
    if let Some(uri) = directory {
        offer["format"] = 2.into();
        offer["directory"] = uri.into();
    }
    println!("{offer}");
    eprintln!("route://id/{id}\nPairing SHA-256 {pin}\nExpires {valid_until}");
    Ok(())
}
