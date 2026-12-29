// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! The resource contract is present only for manifest v2. A legacy service
//! receives its unchanged bootstrap and can keep using data_dir.
use crate::{Bootstrap, CallContext, Connection, FileStore, core};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::PathBuf,
    sync::{Arc, OnceLock, Weak},
};
use zeroize::Zeroize;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseInfo {
    pub path: PathBuf,
    pub schema_version: u32,
}

/// Source format of an upgrade or restore. The bootstrap data_dir points to
/// the private staged copy only. Migrate non-SQLite data before serve().
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviousData {
    pub manifest_version: u16,
    pub data_version: u32,
    pub schema_version: Option<u32>,
    pub restoring: bool,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub data_version: u32,
    pub previous: Option<PreviousData>,
    pub database: Option<DatabaseInfo>,
    pub files: Option<FileStore>,
    pub cache: Option<FileStore>,
    pub config: BTreeMap<String, Value>,
    pub audit_enabled: bool,
    #[serde(skip)]
    pub(crate) channel: Arc<OnceLock<Weak<Connection>>>,
}
impl Drop for Resources {
    fn drop(&mut self) {
        for v in self.config.values_mut() {
            if let Value::String(s) = v {
                s.zeroize()
            }
        }
    }
}
impl Bootstrap {
    pub fn resources(&self) -> Result<&Resources> {
        self.resources
            .as_ref()
            .context("service requires a v2 manifest and a compatible Reign host")
    }
    pub fn config<T: DeserializeOwned>(&self) -> Result<T> {
        // A serde failure message can contain a secret. Never print the offending input.
        serde_json::from_value(serde_json::to_value(&self.resources()?.config)?)
            .map_err(|_| anyhow::anyhow!("service configuration does not match its declared type"))
    }
    pub fn files(&self) -> Result<FileStore> {
        self.resources()?
            .files
            .clone()
            .context("persistent files not declared")
    }
    pub fn cache(&self) -> Result<FileStore> {
        self.resources()?
            .cache
            .clone()
            .context("cache not declared")
    }
    #[cfg(feature = "sqlite")]
    pub async fn database(&self, migrations: &[crate::Migration]) -> Result<crate::ServiceDb> {
        let spec = self
            .resources()?
            .database
            .clone()
            .context("SQLite database not declared")?;
        crate::ServiceDb::migrate(spec, migrations).await
    }
    pub fn audit(&self) -> Result<Audit> {
        let resources = self.resources()?;
        ensure!(resources.audit_enabled, "business audit not declared");
        Ok(Audit(resources.channel.clone()))
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Success,
    Denied,
    Failure,
}
impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failure => "failure",
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub request_id: String,
    pub action: String,
    pub result: Outcome,
}
impl AuditEvent {
    pub fn valid(&self) -> bool {
        self.request_id.len() == 43
            && (1..=96).contains(&self.action.len())
            && self.action.split('.').all(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
            })
    }
}

/// Acknowledged, request-bound audit events travel on the existing private
/// mTLS connection. Attribution is supplied by the Reign gateway.
#[derive(Clone)]
pub struct Audit(Arc<OnceLock<Weak<Connection>>>);
impl Audit {
    pub async fn record(
        &self,
        ctx: &CallContext<'_>,
        action: &str,
        result: Outcome,
    ) -> route::Result<()> {
        let event = AuditEvent {
            request_id: ctx.request_id.into(),
            action: action.into(),
            result,
        };
        if !event.valid() {
            return Err(route::Code::InvalidArgument);
        }
        let conn = self
            .0
            .get()
            .and_then(Weak::upgrade)
            .ok_or(route::Code::Unavailable)?;
        let body = serde_json::to_vec(&event).map_err(|_| route::Code::Internal)?;
        let ack = conn.unary(core("instances.audit"), body).await?;
        if ack.as_ref() != br#"{"ok":true}"# {
            return Err(route::Code::Protocol);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}
pub const LOG_PREFIX: &str = "REIGN_LOG ";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEvent {
    pub level: LogLevel,
    pub message: String,
    pub request_id: Option<String>,
    pub operation: Option<String>,
    pub elapsed_ms: Option<u64>,
    pub error_code: Option<String>,
}
impl LogEvent {
    pub fn new(level: LogLevel, message: impl Into<String>) -> Self {
        Self {
            level,
            message: message.into(),
            request_id: None,
            operation: None,
            elapsed_ms: None,
            error_code: None,
        }
    }
    pub fn request(mut self, ctx: &CallContext<'_>, operation: &str) -> Self {
        self.request_id = Some(ctx.request_id.into());
        self.operation = Some(operation.into());
        self
    }
    pub fn elapsed(mut self, ms: u64) -> Self {
        self.elapsed_ms = Some(ms);
        self
    }
    pub fn error_code(mut self, code: &str) -> Self {
        self.error_code = Some(code.into());
        self
    }
    /// Submit one bounded, untrusted diagnostic line. Never include secrets or message bodies.
    pub fn emit(&self) -> io::Result<()> {
        let line = format!("{LOG_PREFIX}{}\n", serde_json::to_string(self)?);
        if line.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "log line too long",
            ));
        }
        let mut out = io::stdout().lock();
        out.write_all(line.as_bytes())?;
        out.flush()
    }
}
