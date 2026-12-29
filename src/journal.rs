// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Bounded diagnostics. A slow disk must not stop a child from draining
//! stdout or block the Route control plane. Audit events use separate writes.
use crate::{db::Db, manager::View};
use anyhow::Result;
use reign_package::{Level, Logging};
use reign_service::{LOG_PREFIX, LogEvent, LogLevel};
use rusqlite::{Connection, params};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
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
fn store(db: &Connection, line: &Line) -> rusqlite::Result<()> {
    let o = &line.origin;
    let size = 128
        + o.service.len()
        + o.release.len()
        + o.instance.len()
        + line.message.len()
        + line.request.len()
        + line.operation.len()
        + line.error.len()
        + line.actor.len();
    db.execute("INSERT INTO logs(created,service_id,release,instance,level,source,message,request_id,operation,actor,error_code,elapsed_ms,bytes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        params![line.created,o.service,o.release,o.instance,line.level.as_str(),line.source,line.message,
                line.request,line.operation,line.actor,line.error,line.elapsed,size as i64])?;
    Ok(())
}
fn trim(db: &Connection, id: &str, policy: Logging) -> rusqlite::Result<()> {
    let limit = i64::from(policy.max_size_mb) * 1024 * 1024;
    db.execute(
        "DELETE FROM logs WHERE service_id=? AND created < unixepoch()-?",
        params![id, i64::from(policy.retention_days) * 86400],
    )?;
    let used: i64 = db.query_row(
        "SELECT coalesce((SELECT bytes FROM log_usage WHERE service_id=?),0)",
        [id],
        |r| r.get(0),
    )?;
    if used > limit {
        // Evict a little extra space to avoid scanning a full journal per line.
        db.execute("DELETE FROM logs WHERE service_id=?1 AND id <= (
           SELECT id FROM (SELECT id, sum(bytes) OVER (ORDER BY id) AS total FROM logs WHERE service_id=?1)
           WHERE total>=?2 ORDER BY id LIMIT 1)",params![id,used-limit+limit/10])?;
    }
    Ok(())
}

type Policies = Arc<RwLock<HashMap<String, (Logging, i64)>>>;
#[derive(Clone)]
pub struct Journal {
    pub db: Db,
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
    pub async fn open(root: &Path, core: &Db, views: &BTreeMap<String, View>) -> Result<Self> {
        let path = root.join("logs/events.sqlite3");
        let db = Db::journal(&path)?;
        let reader = Db::reader(&path)?;
        let mut map = HashMap::new();
        for (id, view) in views {
            if let Some(record) = &view.record {
                map.insert(
                    id.clone(),
                    (record.active.manifest.logging.unwrap_or_default(), 0),
                );
            }
        }
        core.run(move |conn| {
            let mut stmt = conn.prepare("SELECT service_id,policy,revision FROM log_policies")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let policy: Logging =
                    serde_json::from_str(&row.get::<_, String>(1)?).map_err(anyhow::Error::from)?;
                if !policy.valid() {
                    return Err(crate::Error::bad("日志策略无效"));
                }
                map.insert(row.get(0)?, (policy, row.get(2)?));
            }
            Ok(map)
        })
        .await
        .map_err(crate::cli_error)
        .map(|map| {
            let (tx, rx) = mpsc::channel(1024);
            let policies = Arc::new(RwLock::new(map));
            let dropped = Arc::new(AtomicU64::new(0));
            tokio::spawn(writer(rx, db, policies.clone(), dropped.clone()));
            Self {
                db: reader,
                tx,
                policies,
                dropped,
            }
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
                    let mut ids = BTreeSet::new();
                    for l in lines {
                        ids.insert(l.origin.service.clone());
                        store(tx, &l)?;
                    }
                    if cleanup {
                        let mut stmt = tx.prepare("SELECT service_id FROM log_usage")?;
                        for key in stmt.query_map([], |r| r.get::<_, String>(0))? {
                            ids.insert(key?);
                        }
                    }
                    for id in ids {
                        let policy = map.read().unwrap().get(&id).copied().unwrap_or_default().0;
                        trim(tx, &id, policy)?;
                    }
                    Ok(())
                })
                .await
                .is_err()
        {
            dropped.fetch_add(n as u64, Ordering::Relaxed);
            eprintln!("写入诊断日志失败，请检查磁盘空间");
        }
        if cleanup {
            let _ = db
                .run(|c| {
                    c.execute_batch("PRAGMA incremental_vacuum(512)")?;
                    Ok(())
                })
                .await;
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
    fn retention_and_quotas_are_scoped_to_one_service() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(include_str!("journal.sql"))?;
        let mut origin = Origin::host();
        let mut old = origin.line("host", Level::Info, "expired");
        old.created = 1;
        store(&db, &old)?;
        origin.service = "second".into();
        let mut protected = origin.line("host", Level::Info, "untouched");
        protected.created = 1;
        store(&db, &protected)?;
        let policy = Logging {
            level: Level::Info,
            retention_days: 1,
            max_size_mb: 1,
        };
        trim(&db, "reign", policy)?;
        let count = |s: &str| db.query_row(s, [], |r| r.get::<_, i64>(0));
        assert_eq!(count("SELECT count(*) FROM logs")?, 1);
        let repeated = Origin::host().line("host", Level::Info, &"x".repeat(4000));
        for _ in 0..310 {
            store(&db, &repeated)?;
        }
        trim(&db, "reign", policy)?;
        let used = count("SELECT bytes FROM log_usage WHERE service_id='reign'")?;
        assert!(used > 0 && used <= 1024 * 1024);
        assert_eq!(
            used,
            count("SELECT SUM(bytes) FROM logs WHERE service_id='reign'")?
        );
        assert_eq!(
            count("SELECT count(*) FROM logs WHERE service_id='second'")?,
            1
        );
        Ok(())
    }
}
