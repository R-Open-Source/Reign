// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Events are inserted by the same transaction as their host-side changes.
use sqlx::PgConnection;

pub async fn record(
    db: &mut PgConnection,
    actor: &str,
    service: &str,
    action: &str,
    result: &str,
    target: &str,
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO audit_events(source,actor,service_id,action,result,target) VALUES('host',$1,$2,$3,$4,$5)")
        .bind(actor).bind(service).bind(action).bind(result).bind(target).execute(db).await?;
    Ok(())
}
pub async fn business(
    db: &mut PgConnection,
    user: &str,
    service: &str,
    operation: &str,
    event: &reign_service::AuditEvent,
) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO audit_events(source,actor,service_id,action,result,target,request_id) VALUES('service',$1,$2,$3,$4,$5,$6)")
        .bind(user).bind(service).bind(&event.action).bind(event.result.as_str()).bind(operation).bind(&event.request_id)
        .execute(db).await?;
    Ok(())
}
