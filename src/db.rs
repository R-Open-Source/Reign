// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! PostgreSQL is the only online database. Service pools never receive the
//! controller's credentials. Use a dedicated database and non-superuser owner.
use crate::{config::Config, error::Result};
use anyhow::{Context, ensure};
use futures_util::future::BoxFuture;
use sqlx::{
    ConnectOptions, Connection, PgConnection, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{sync::Arc, time::Duration};
use url::Url;
use zeroize::Zeroizing;

pub const SCHEMA: i32 = 1;
pub const NOW: &str = "floor(extract(epoch from clock_timestamp()))::bigint";

#[derive(Clone)]
pub struct Db {
    pub pool: PgPool,
    pub(crate) url: Arc<Zeroizing<String>>,
}

fn options(url: &str) -> anyhow::Result<PgConnectOptions> {
    Ok(url
        .parse::<PgConnectOptions>()
        .map_err(|_| anyhow::anyhow!("无效的 PostgreSQL 连接配置"))?
        .application_name("reign")
        .disable_statement_logging())
}
pub fn validate_url(raw: &str) -> anyhow::Result<Url> {
    let mut url = Url::parse(raw).map_err(|_| anyhow::anyhow!("请设置 PostgreSQL 连接地址"))?;
    ensure!(
        matches!(url.scheme(), "postgresql" | "postgres")
            && url.host().is_some()
            && !url.username().is_empty()
            && url.password().is_some_and(|p| !p.is_empty())
            && url.fragment().is_none()
            && url.path().strip_prefix('/').is_some_and(|d| !d.is_empty()
                && d.len() <= 63
                && d.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))),
        "请配置独立 PostgreSQL 数据库、主机、用户和密码"
    );
    let mut mode = None;
    let mut ca = false;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "sslmode" if mode.is_none() && matches!(v.as_ref(), "verify-full" | "disable") => {
                mode = Some(v.into_owned())
            }
            "sslrootcert" if !ca && v.starts_with('/') => ca = true,
            _ => anyhow::bail!(
                "连接参数仅支持 sslmode=verify-full 或显式 sslmode=disable，以及 sslrootcert"
            ),
        }
    }
    if mode.is_none() {
        url.query_pairs_mut().append_pair("sslmode", "verify-full");
    }
    Ok(url)
}

impl Db {
    pub async fn connect() -> anyhow::Result<Self> {
        let raw = Zeroizing::new(crate::config::required_secret("REIGN_DATABASE_URL")?);
        Self::connect_to(&raw).await
    }
    pub async fn connect_to(raw: &str) -> anyhow::Result<Self> {
        let url = Zeroizing::new(validate_url(raw)?.to_string());
        let pool = PgPoolOptions::new()
            .max_connections(16)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(options(&url)?)
            .await
            .context("无法连接 Reign PostgreSQL 账号库")?;
        // Check before changing the cluster: the bundled archive tools set
        // transaction_timeout, which doesn't exist before PostgreSQL 17.
        let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::int")
            .fetch_one(&pool)
            .await?;
        ensure!(
            (170000..190000).contains(&version),
            "此版 Reign 需要 PostgreSQL 17 或 18，当前为 {}，未改动数据库",
            version / 10000
        );
        Ok(Self {
            pool,
            url: Arc::new(url),
        })
    }
    /// Also lock in PostgreSQL, because two different volumes can point at
    /// the same database. A lost lock connection stops the supervisor.
    pub async fn guard(&self, exclusive: bool, server: bool) -> anyhow::Result<PgConnection> {
        let mut lock = PgConnection::connect_with(&options(&self.url)?).await?;
        let sql = if exclusive {
            "SELECT pg_try_advisory_lock(1883691,1)"
        } else {
            "SELECT pg_try_advisory_lock_shared(1883691,1)"
        };
        ensure!(
            sqlx::query_scalar::<_, bool>(sql)
                .fetch_one(&mut lock)
                .await?,
            "账号库正在使用，请先停服"
        );
        if server {
            ensure!(
                sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock(1883691,2)")
                    .fetch_one(&mut lock)
                    .await?,
                "同一数据库已有运行中的 Reign"
            );
        }
        Ok(lock)
    }
    pub async fn empty(&self) -> anyhow::Result<bool> {
        Ok(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S'))").fetch_one(&self.pool).await?)
    }
    /// Revoke default public access before any per-generation login can exist.
    pub async fn secure(&self) -> anyhow::Result<()> {
        let (db_name,owned,capable):(String,bool,bool)=sqlx::query_as(
            "SELECT current_database()::text, pg_has_role(d.datdba,'USAGE'),(r.rolcreatedb AND r.rolcreaterole) OR r.rolsuper
             FROM pg_database d JOIN pg_roles r ON r.rolname=current_user WHERE d.datname=current_database()")
            .fetch_one(&self.pool).await?;
        ensure!(
            owned && capable,
            "需要 PostgreSQL 专用数据库及具备 CREATEDB、CREATEROLE 的数据库所有者"
        );
        let sql = sqlx::query_scalar::<_, String>(
            "SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', $1::text)",
        )
        .bind(db_name)
        .fetch_one(&self.pool)
        .await?;
        sqlx::query(&sql).execute(&self.pool).await?;
        Ok(())
    }
    pub async fn initialize(
        tx: &mut PgConnection,
        volume: &str,
        storage: &str,
    ) -> anyhow::Result<()> {
        for schema in [
            include_str!("schema.sql"),
            include_str!("services.sql"),
            include_str!("resources.sql"),
            include_str!("journal.sql"),
        ] {
            sqlx::raw_sql(schema).execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO reign_state VALUES(1,$1,$2,$3)")
            .bind(SCHEMA)
            .bind(volume)
            .bind(storage)
            .execute(&mut *tx)
            .await?;
        Ok(())
    }
    pub async fn check_volume(&self, cfg: &Config) -> anyhow::Result<String> {
        let (version, volume, storage): (i32, String, String) =
            sqlx::query_as("SELECT format,volume_id,storage_id FROM reign_state WHERE id=1")
                .fetch_optional(&self.pool)
                .await
                .context("账号库未初始化，请运行 reign init 或离线迁移")?
                .context("缺少实例信息")?;
        ensure!(version == SCHEMA, "不兼容的 PostgreSQL 数据版本");
        let path = cfg.state_dir.join("volume.id");
        ensure!(
            path.symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() == 43)
                && std::fs::read_to_string(path)? == volume,
            "数据卷与 PostgreSQL 实例不匹配，拒绝启动"
        );
        Ok(storage)
    }
    pub async fn write<T: Send>(
        &self,
        f: impl for<'a> FnOnce(&'a mut PgConnection) -> BoxFuture<'a, Result<T>> + Send,
    ) -> Result<T> {
        let mut tx = self.pool.begin().await?;
        let value = f(&mut tx).await?;
        tx.commit().await?;
        Ok(value)
    }
    pub async fn cleanup(&self) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        for table in ["sessions", "pending", "codes", "devices", "grants"] {
            sqlx::query(&format!("DELETE FROM {table} WHERE expires<={NOW}"))
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
