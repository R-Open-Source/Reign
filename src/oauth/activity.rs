// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Keep a first and a most recent observation on the grant itself. Revocation,
//! expiry and account deletion remove both. Never accept a client-supplied IP.
use crate::{auth::Identity, db::Db};
use std::{
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

pub async fn prepare(db: &Db) -> anyhow::Result<()> {
    // Nullable for existing grants. Do not substitute an address from a
    // subsequent connection for one we did not observe at issuance.
    sqlx::query(
        "ALTER TABLE grants
         ADD COLUMN IF NOT EXISTS origin_ip inet,
         ADD COLUMN IF NOT EXISTS login_method text,
         ADD COLUMN IF NOT EXISTS platform text,
         ADD COLUMN IF NOT EXISTS last_ip inet,
         ADD COLUMN IF NOT EXISTS last_transport text,
         ADD COLUMN IF NOT EXISTS last_seen bigint",
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub ip: IpAddr,
    pub transport: &'static str,
}
impl Source {
    pub fn route(peer: &route::Peer) -> Self {
        Self {
            ip: peer.address.ip().to_canonical(),
            transport: match peer.transport {
                route::Transport::Quic => "quic",
                route::Transport::TcpTls => "tcp",
            },
        }
    }
}

pub struct Origin {
    pub source: Source,
    pub method: &'static str,
    pub platform: Option<&'static str>,
}

/// Platform is only a UI hint. Discard arbitrary text, hostnames and versions.
pub fn platform(value: Option<&str>) -> Option<&'static str> {
    match value? {
        "macos" => Some("macOS"),
        "windows" => Some("Windows"),
        "linux" => Some("Linux"),
        "android" => Some("Android"),
        "ios" => Some("iOS / iPadOS"),
        "freebsd" => Some("FreeBSD"),
        _ => None,
    }
}

#[derive(Default)]
pub struct Activity(Mutex<Option<(Source, Instant)>>);

impl Activity {
    // One tracker per authenticated Route connection. The SQL predicate also
    // coalesces reconnects and prevents a rotated token from updating a grant.
    pub async fn observe(&self, db: &Db, user: &Identity, peer: &route::Peer) {
        let source = Source::route(peer);
        {
            let mut last = self.0.lock().unwrap();
            if last.is_some_and(|(s, at)| s == source && at.elapsed() < Duration::from_secs(60)) {
                return;
            }
            *last = Some((source, Instant::now()));
        }
        if sqlx::query(
            "UPDATE grants SET last_ip=$3::text::inet,last_transport=$4,
                last_seen=extract(epoch FROM statement_timestamp())::bigint
             WHERE id=$1 AND access_hash=$2 AND access_expires>extract(epoch FROM statement_timestamp())
               AND (last_seen IS NULL OR last_seen<=extract(epoch FROM statement_timestamp())-60
                    OR last_ip IS DISTINCT FROM $3::text::inet OR last_transport IS DISTINCT FROM $4)",
        )
        .bind(&user.grant)
        .bind(&user.hash)
        .bind(source.ip.to_string())
        .bind(source.transport)
        .execute(&db.pool)
        .await
        .is_err()
        {
            eprintln!("未能更新授权的最近活动时间");
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn platform_is_a_label_only() {
        assert_eq!(super::platform(Some("macos")), Some("macOS"));
        assert_eq!(super::platform(Some("ios")), Some("iOS / iPadOS"));
        assert_eq!(super::platform(None), None);
        assert_eq!(super::platform(Some("10.0.0.1")), None);
        assert_eq!(super::platform(Some("Linux desktop-4")), None);
    }
}
