// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Only a fresh server boot can open the web setup window. Neither a missing
//! administrator nor a restored or upgraded database ever reopens it.
use crate::{archive, audit, auth, config::Config, db::Db};
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS reign_setup (
    id INT PRIMARY KEY CHECK (id = 1),
    pending BOOLEAN NOT NULL DEFAULT false,
    code_hash TEXT,
    expires BIGINT,
    public_uri TEXT,
    lan_uri TEXT,
    revision BIGINT NOT NULL DEFAULT 0,
    CHECK ((code_hash IS NULL) = (expires IS NULL)),
    CHECK (pending OR code_hash IS NULL)
);
INSERT INTO reign_setup (id) VALUES (1) ON CONFLICT DO NOTHING;";

/// Called with both the volume and the PostgreSQL locks. Web and CLI
/// initialization use the same empty-target checks and instance identity.
pub async fn initialize(cfg: &Config, db: &Db, username: Option<&str>) -> Result<()> {
    archive::fresh(cfg, db).await?;
    let admin = if let Some(name) = username {
        ensure!(
            auth::valid_username(name),
            "用户名需为 3 至 48 位英文字母、数字、点、横线或下划线"
        );
        let password = Zeroizing::new(crate::read_password()?);
        Some((
            name,
            auth::password_hash(&password).map_err(crate::cli_error)?,
        ))
    } else {
        None
    };
    db.secure().await?;
    let volume = auth::secret();
    let mut tx = db.pool.begin().await?;
    Db::initialize(&mut tx, &volume, &auth::secret()).await?;
    sqlx::raw_sql(SCHEMA).execute(&mut *tx).await?;
    if let Some((name, hash)) = admin {
        first_admin(&mut tx, name, &hash, "cli").await?;
    } else {
        sqlx::query("UPDATE reign_setup SET pending=true WHERE id=1")
            .execute(&mut *tx)
            .await?;
    }
    archive::mark_volume(cfg, &volume)?;
    tx.commit().await?;
    Ok(())
}

pub async fn first_admin(
    tx: &mut sqlx::PgConnection,
    username: &str,
    hash: &str,
    actor: &str,
) -> sqlx::Result<String> {
    let id = auth::secret();
    sqlx::query(
        "INSERT INTO users(id,username,display_name,password_hash,admin) VALUES($1,$2,$2,$3,true)",
    )
    .bind(&id)
    .bind(username)
    .bind(hash)
    .execute(&mut *tx)
    .await?;
    audit::record(tx, actor, "reign", "account.init", "success", username).await?;
    Ok(id)
}

pub async fn prepare(db: &Db) -> Result<bool> {
    // Pre-upgrade databases get a closed record, even if their users are gone.
    let mut tx = db.pool.begin().await?;
    sqlx::raw_sql(SCHEMA).execute(&mut *tx).await?;
    let (pending, has_users): (bool, bool) =
        sqlx::query_as("SELECT pending, EXISTS(SELECT FROM users) FROM reign_setup WHERE id=1")
            .fetch_one(&mut *tx)
            .await?;
    ensure!(
        !pending || !has_users,
        "初始化状态与账号库不符，拒绝开放首次设置"
    );
    tx.commit().await?;
    Ok(pending)
}

pub async fn pending(db: &Db) -> Result<bool> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('public.reign_setup') IS NOT NULL")
        .fetch_one(&db.pool)
        .await?;
    if !exists {
        return Ok(false);
    }
    Ok(
        sqlx::query_scalar("SELECT pending FROM reign_setup WHERE id=1")
            .fetch_one(&db.pool)
            .await?,
    )
}

/// Re-issuing invalidates the previous code. The service never logs its value.
pub async fn issue_code(db: &Db) -> Result<()> {
    ensure!(pending(db).await?, "此实例已初始化，不能再次领取设置码");
    let code = Zeroizing::new(auth::secret());
    let mut tx = db.pool.begin().await?;
    let n = sqlx::query(
        "UPDATE reign_setup SET code_hash=$1,expires=floor(extract(epoch FROM clock_timestamp()))::bigint+900
         WHERE id=1 AND pending AND NOT EXISTS(SELECT FROM users)"
    ).bind(auth::digest(&code)).execute(&mut *tx).await?.rows_affected();
    ensure!(n == 1, "此实例已初始化，不能再次领取设置码");
    audit::record(&mut tx, "cli", "reign", "setup.issue", "success", "").await?;
    tx.commit().await?;
    eprintln!("一次性设置码 15 分钟内有效。仅在自己的 Reign 初始化页输入。");
    println!("{}", code.as_str());
    Ok(())
}
