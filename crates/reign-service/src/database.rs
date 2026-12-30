// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! PostgreSQL is provisioned per service generation. Migrations, schema
//! checksums and the new version commit together on the candidate database.
use crate::DatabaseInfo;
use anyhow::{Context, Result, ensure};
use sqlx::{
    ConnectOptions,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::time::Duration;

pub type ServiceDb = sqlx::PgPool;

pub(crate) async fn open(info: &DatabaseInfo, migrations: &[&str]) -> Result<ServiceDb> {
    ensure!(
        info.schema_version > 0 && migrations.len() == info.schema_version as usize,
        "provide one migration for each version of the signed PostgreSQL schema"
    );
    let options = info
        .url
        .parse::<PgConnectOptions>()
        .map_err(|_| anyhow::anyhow!("invalid managed PostgreSQL configuration"))?
        .application_name("reign-service")
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .context("opening managed PostgreSQL database")?;
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(1883691,3)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS public.reign_migrations(
          version INTEGER PRIMARY KEY CHECK(version>0), checksum TEXT NOT NULL)",
    )
    .execute(&mut *tx)
    .await?;
    let applied: Vec<(i32, String)> =
        sqlx::query_as("SELECT version,checksum FROM public.reign_migrations ORDER BY version")
            .fetch_all(&mut *tx)
            .await?;
    ensure!(
        applied.len() <= migrations.len(),
        "database downgrade refused"
    );
    for (n, sql) in migrations.iter().enumerate() {
        let version = (n + 1) as i32;
        let digest = format!(
            "{:x}",
            <sha2::Sha256 as sha2::Digest>::digest(sql.as_bytes())
        );
        if let Some((stored, hash)) = applied.get(n) {
            ensure!(
                *stored == version && *hash == digest,
                "previously applied migration {version} changed"
            );
            continue;
        }
        ensure!(!sql.trim().is_empty(), "empty migration {version}");
        // sqlx::raw_sql accepts a multi-statement migration. The product must
        // not issue transaction-control or cross-database commands here.
        sqlx::raw_sql(sql)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("migration {version} failed"))?;
        sqlx::query("INSERT INTO public.reign_migrations(version,checksum) VALUES($1,$2)")
            .bind(version)
            .bind(digest)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(pool)
}
