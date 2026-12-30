// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Bounded diagnostics. A slow disk must not stop a child from draining
//! stdout or block the Route control plane. Audit events use separate writes.
use crate::{db::Db, manager::View};
use anyhow::Result;
use reign_package::{Level, Logging};
use reign_service::{LOG_PREFIX, LogEvent, LogLevel};
use sqlx::{PgConnection, Postgres, QueryBuilder};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::{mpsc, oneshot},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Origin {
    pub service: String,
    pub release: String,
    pub instance: String,
}
impl Origin {
    pub fn host() -> Self {
        Self {
            service: "reign".into(),
            release: env!("CARGO_PKG_VERSION").into(),
            instance: String::new(),
        }
    }
    pub fn line(&self, source: &'static str, level: Level, message: &str) -> Line {
        Line {
            origin: self.clone(),
            source,
            level,
            message: message.into(),
            request: String::new(),
            operation: String::new(),
            error: String::new(),
            actor: String::new(),
            elapsed: None,
            created: chrono::Utc::now().timestamp(),
        }
    }
}

pub struct Line {
    pub origin: Origin,
    pub level: Level,
    pub source: &'static str,
    pub message: String,
    pub request: String,
    pub operation: String,
    pub error: String,
    pub actor: String,
    pub elapsed: Option<i64>,
    created: i64,
}
async fn store(db: &mut PgConnection, lines: &[Box<Line>]) -> sqlx::Result<()> {
    let mut q: QueryBuilder<Postgres> = QueryBuilder::new(
        "INSERT INTO logs(created,service_id,release,instance,level,source,message,request_id,operation,actor,error_code,elapsed_ms,bytes) ",
    );
    q.push_values(lines, |mut row, l| {
        let o = &l.origin;
        let size = 128
            + o.service.len()
            + o.release.len()
            + o.instance.len()
            + l.message.len()
            + l.request.len()
            + l.operation.len()
            + l.error.len()
            + l.actor.len();
        row.push_bind(l.created)
            .push_bind(&o.service)
            .push_bind(&o.release)
            .push_bind(&o.instance)
            .push_bind(l.level.as_str())
            .push_bind(l.source)
            .push_bind(&l.message)
            .push_bind(&l.request)
            .push_bind(&l.operation)
            .push_bind(&l.actor)
            .push_bind(&l.error)
            .push_bind(l.elapsed)
            .push_bind(size as i64);
    });
    q.build().persistent(false).execute(db).await?;
    Ok(())
}

async fn trim(db: &mut PgConnection, id: &str, policy: Logging) -> sqlx::Result<()> {
    let limit = i64::from(policy.max_size_mb) << 20;
    let days = i64::from(policy.retention_days) * 86400;
    sqlx::query("DELETE FROM logs WHERE service_id=$1 AND created<floor(extract(epoch FROM now()))::bigint-$2")
        .bind(id).bind(days).execute(&mut *db).await?;
    let used = sqlx::query_scalar::<_, i64>(
        "SELECT coalesce((SELECT bytes FROM log_usage WHERE service_id=$1),0)",
    )
    .bind(id)
    .fetch_one(&mut *db)
    .await?;
    if used > limit {
        sqlx::query(
            "DELETE FROM logs WHERE service_id=$1 AND id<=(SELECT id FROM
           (SELECT id,sum(bytes) OVER (ORDER BY id) AS total FROM logs WHERE service_id=$1) s
            WHERE total>=$2::bigint ORDER BY id LIMIT 1)",
        )
        .bind(id)
        .bind(used - limit + limit / 10)
        .execute(db)
        .await?;
    }
    Ok(())
}

type Policies = Arc<RwLock<HashMap<String, (Logging, i64)>>>;
#[derive(Clone)]
pub struct Journal {
    tx: mpsc::Sender<Command>,
    policies: Policies,
    pub dropped: Arc<AtomicU64>,
}
enum Command {
    Line(Box<Line>),
    Flush(oneshot::Sender<()>),
    Clean,
}
impl Journal {
    pub async fn open(core: &Db, views: &BTreeMap<String, View>) -> Result<Self> {
        let mut map = HashMap::new();
        for (id, v) in views {
            if let Some(record) = &v.record {
                map.insert(
                    id.clone(),
                    (record.active.manifest.logging.unwrap_or_default(), 0),
                );
            }
        }
        let rows: Vec<(String, String, i64)> =
            sqlx::query_as("SELECT service_id,policy,revision FROM log_policies")
                .fetch_all(&core.pool)
                .await?;
        for (id, raw, revision) in rows {
            let policy: Logging = serde_json::from_str(&raw)?;
            anyhow::ensure!(policy.valid(), "日志策略无效");
            map.insert(id, (policy, revision));
        }
        let (tx, rx) = mpsc::channel(1024);
        let policies = Arc::new(RwLock::new(map));
        let dropped = Arc::new(AtomicU64::new(0));
        tokio::spawn(writer(rx, core.clone(), policies.clone(), dropped.clone()));
        Ok(Self {
            tx,
            policies,
            dropped,
        })
    }
    pub fn policy(&self, service: &str) -> (Logging, i64) {
        self.policies
            .read()
            .unwrap()
            .get(service)
            .copied()
            .unwrap_or_default()
    }
    pub fn defaults(&self, service: &str, policy: Logging) {
        let mut map = self.policies.write().unwrap();
        if map.get(service).is_none_or(|(_, rev)| *rev == 0) {
            map.insert(service.into(), (policy, 0));
        }
    }
    pub async fn change(&self, service: String, policy: Logging, revision: i64) {
        self.policies
            .write()
            .unwrap()
            .insert(service, (policy, revision));
        let _ = self.tx.send(Command::Clean).await;
    }
    pub fn send(&self, line: Line) {
        self.enqueue(line, None);
    }
    fn enqueue(&self, line: Line, declared: Option<Level>) {
        // Child output can arrive before a new release is committed. Honor
        // its signed threshold from the first byte unless an admin overrides it.
        let (policy, revision) = self.policy(&line.origin.service);
        let threshold = if revision > 0 {
            policy.level
        } else {
            declared.unwrap_or(policy.level)
        };
        if line.level >= threshold && self.tx.try_send(Command::Line(Box::new(line))).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub async fn flush(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Command::Flush(tx)).await.is_ok() {
            let _ = rx.await;
        }
    }
    pub fn pipe(
        &self,
        origin: Origin,
        stderr: bool,
        threshold: Level,
        mut stream: impl AsyncRead + Unpin + Send + 'static,
        secrets: Arc<Zeroizing<Vec<String>>>,
    ) {
        let journal = self.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            let mut line = Vec::new();
            let mut overflow = false;
            let mut pem = false;
            loop {
                let count = stream.read(&mut buf).await.unwrap_or(0);
                for byte in &buf[..count] {
                    if *byte != b'\n' {
                        if line.len() < 4096 {
                            line.push(*byte)
                        } else {
                            overflow = true
                        }
                        continue;
                    }
                    let msg = decode(&origin, &line, stderr, &secrets, &mut pem, overflow);
                    if let Some(msg) = msg {
                        journal.enqueue(msg, Some(threshold))
                    }
                    line.clear();
                    overflow = false;
                }
                if count == 0 {
                    if let Some(msg) = decode(&origin, &line, stderr, &secrets, &mut pem, overflow)
                    {
                        journal.enqueue(msg, Some(threshold))
                    }
                    break;
                }
            }
        });
    }
}

async fn writer(
    mut rx: mpsc::Receiver<Command>,
    db: Db,
    policies: Policies,
    dropped: Arc<AtomicU64>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(300));
    let mut commands = Vec::with_capacity(128);
    loop {
        tokio::select! {
            _=tick.tick()=>commands.push(Command::Clean),
            count=rx.recv_many(&mut commands,128)=>if count==0{break},
        }
        let mut flush = Vec::new();
        let mut lines = Vec::new();
        let mut cleanup = false;
        for c in commands.drain(..) {
            match c {
                Command::Line(l) => lines.push(l),
                Command::Flush(tx) => flush.push(tx),
                Command::Clean => cleanup = true,
            }
        }
        let map = policies.clone();
        let n = lines.len();
        if (n > 0 || cleanup)
            && db
                .write(move |tx| {
                    Box::pin(async move {
                        let mut ids: BTreeSet<String> =
                            lines.iter().map(|l| l.origin.service.clone()).collect();
                        if !lines.is_empty() {
                            store(tx, &lines).await?;
                        }
                        if cleanup {
                            ids.extend(
                                sqlx::query_scalar::<_, String>("SELECT service_id FROM log_usage")
                                    .fetch_all(&mut *tx)
                                    .await?,
                            );
                        }
                        for id in ids {
                            let policy =
                                map.read().unwrap().get(&id).copied().unwrap_or_default().0;
                            trim(tx, &id, policy).await?;
                        }
                        Ok(())
                    })
                })
                .await
                .is_err()
        {
            dropped.fetch_add(n as u64, Ordering::Relaxed);
            eprintln!("诊断日志写入失败，请检查 PostgreSQL");
        }
        for tx in flush {
            let _ = tx.send(());
        }
    }
}

fn label(s: &str, max: usize) -> bool {
    s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}
fn sensitive(s: &str, secrets: &[String]) -> bool {
    let s_lower = s.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "passphrase",
        "authorization",
        "bearer ",
        "cookie",
        "token",
        "api_key",
        "apikey",
        "api-key",
        "credential",
        "private key",
        "client_key",
        "secret",
        "reign_session",
        "csrf",
        "密码",
        "私钥",
        "密钥",
        "口令",
        "令牌",
        "database_url",
    ]
    .iter()
    .any(|k| s_lower.contains(k))
        || secrets
            .iter()
            .any(|secret| !secret.is_empty() && s.contains(secret))
        || s.split(|ch: char| !ch.is_ascii_alphanumeric() && !"-_+/=".contains(ch))
            .any(|w| w.len() >= 32)
}
fn decode(
    origin: &Origin,
    raw: &[u8],
    stderr: bool,
    secrets: &[String],
    pem: &mut bool,
    overflow: bool,
) -> Option<Line> {
    let text = String::from_utf8_lossy(raw);
    let text = text.trim();
    if text.is_empty() && !overflow {
        return None;
    }
    if text.contains("-----BEGIN ") {
        *pem = true
    }
    let hidden = *pem || overflow;
    if text.contains("-----END ") {
        *pem = false
    }
    let mut line = origin.line(
        if stderr { "stderr" } else { "stdout" },
        if stderr { Level::Error } else { Level::Info },
        text,
    );
    if hidden {
        line.message = "[已隐藏超长或敏感输出]".into();
        return Some(line);
    }
    if let Some(json) = text.strip_prefix(LOG_PREFIX) {
        let Ok(e) = serde_json::from_str::<LogEvent>(json) else {
            line.message = "[结构化日志无效]".into();
            return Some(line);
        };
        line.source = "sdk";
        line.level = match e.level {
            LogLevel::Trace => Level::Trace,
            LogLevel::Debug => Level::Debug,
            LogLevel::Info => Level::Info,
            LogLevel::Warn => Level::Warn,
            LogLevel::Error => Level::Error,
        };
        line.message = e.message;
        line.request = e
            .request_id
            .filter(|s| s.len() == 43 && label(s, 43))
            .unwrap_or_default();
        line.error = e.error_code.filter(|s| label(s, 64)).unwrap_or_default();
        line.operation = e.operation.filter(|s| label(s, 128)).unwrap_or_default();
        line.elapsed = e.elapsed_ms.and_then(|x| i64::try_from(x).ok());
    }
    for field in [&mut line.message, &mut line.operation, &mut line.error] {
        if sensitive(field, secrets) {
            *field = "[已脱敏]".into()
        } else {
            field.retain(|c| !c.is_control())
        }
    }
    if secrets
        .iter()
        .any(|s| !s.is_empty() && line.request.contains(s))
    {
        line.request.clear()
    }
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_output_is_redacted_before_persistence() {
        let origin = Origin::host();
        let keys = vec!["sample-key".to_owned()];
        let mut pem = false;
        for (text, hidden) in [
            ("ordinary diagnostic", false),
            ("Authorization: test", true),
            ("hello sample-key", true),
            ("-----BEGIN PRIVATE KEY-----", true),
            ("wrapped-short", true),
            ("-----END PRIVATE KEY-----", true),
            ("normal again", false),
            ("REIGN_LOG not-json", true),
        ] {
            let line = decode(&origin, text.as_bytes(), true, &keys, &mut pem, false).unwrap();
            assert_eq!(line.message != text, hidden);
            assert_eq!(line.level, Level::Error);
        }
        let mut event = LogEvent::new(LogLevel::Warn, "hello sample-key")
            .elapsed(27)
            .error_code("sample-key");
        event.request_id = Some("!invalid".into());
        let encoded = format!("{LOG_PREFIX}{}", serde_json::to_string(&event).unwrap());
        let line = decode(&origin, encoded.as_bytes(), false, &keys, &mut pem, false).unwrap();
        assert_eq!(line.message, "[已脱敏]");
        assert_eq!(line.error, "[已脱敏]");
        assert!(line.request.is_empty());
        assert_eq!(line.level, Level::Warn);
        assert_eq!(line.elapsed, Some(27));
        let overflow = decode(&origin, b"oversize", false, &keys, &mut pem, true).unwrap();
        assert_ne!(overflow.message, "oversize");
    }

    #[test]
    fn level_order_preserves_errors() {
        assert!(
            Level::Trace < Level::Info && Level::Info < Level::Warn && Level::Warn < Level::Error
        );
    }
}
