// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! The caller owns the transaction. No request bodies, credentials, secrets,
//! arbitrary service messages or administrator-supplied SQL enter the audit log.
use rusqlite::{Connection, params};

pub fn record(
    db: &Connection,
    actor: &str,
    service: &str,
    action: &str,
    result: &str,
    target: &str,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO audit_events(source,actor,service_id,action,result,target) VALUES('host',?,?,?,?,?)",
        params![actor,service,action,result,target])?;
    Ok(())
}

pub fn business(
    db: &Connection,
    user: &str,
    service: &str,
    operation: &str,
    event: &reign_service::AuditEvent,
) -> rusqlite::Result<()> {
    db.execute(
        "INSERT INTO audit_events(source,actor,service_id,action,result,target,request_id) VALUES('service',?,?,?,?,?,?)",
        params![user,service,event.action,event.result.as_str(),operation,event.request_id])?;
    Ok(())
}
