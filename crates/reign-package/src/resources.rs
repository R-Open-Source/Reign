// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Resource declarations are part of the signed service manifest. No host paths,
//! database URLs, secrets, executable hooks or arbitrary environment variables.
use super::{Manifest, valid_name};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Storage {
    Legacy(String),
    Managed(FilePolicy),
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilePolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default)]
    pub files: bool,
    #[serde(default)]
    pub cache: bool,
    #[serde(default)]
    pub max_size_mb: Option<u64>,
    #[serde(default)]
    pub cache_max_mb: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub engine: String,
    pub schema_version: u32,
    #[serde(default = "yes")]
    pub backup_before_migration: bool,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Trace,
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}
impl Level {
    pub const ALL: [Self; 5] = [
        Self::Trace,
        Self::Debug,
        Self::Info,
        Self::Warn,
        Self::Error,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|l| l.as_str().eq_ignore_ascii_case(s))
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Logging {
    pub level: Level,
    pub retention_days: u16,
    pub max_size_mb: u16,
}
impl Default for Logging {
    fn default() -> Self {
        Self {
            level: Level::Info,
            retention_days: 14,
            max_size_mb: 64,
        }
    }
}
impl Logging {
    pub fn valid(self) -> bool {
        (1..=365).contains(&self.retention_days) && (1..=4096).contains(&self.max_size_mb)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub enabled: bool,
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    String,
    Integer,
    Boolean,
    Choice,
    Secret,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub label: String,
    pub kind: Kind,
    #[serde(default)]
    pub default: Value,
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub max: Option<i64>,
    #[serde(default)]
    pub choices: Vec<String>,
}

impl Setting {
    pub fn accepts(&self, v: &Value) -> bool {
        match self.kind {
            Kind::String | Kind::Secret => v.as_str().is_some_and(|s| {
                s.len() <= 1024
                    && !s.chars().any(char::is_control)
                    && (self.kind != Kind::Secret || !s.trim().is_empty())
            }),
            Kind::Integer => v.as_i64().is_some_and(|n| {
                self.min.is_none_or(|a| n >= a) && self.max.is_none_or(|b| n <= b)
            }),
            Kind::Boolean => v.is_boolean(),
            Kind::Choice => v
                .as_str()
                .is_some_and(|s| self.choices.iter().any(|c| c == s)),
        }
    }
    pub fn parse(&self, text: &str) -> Option<Value> {
        let v = match self.kind {
            Kind::Integer => Value::from(text.parse::<i64>().ok()?),
            Kind::Boolean => Value::from(text.parse::<bool>().ok()?),
            _ => Value::String(text.to_owned()),
        };
        self.accepts(&v).then_some(v)
    }
}

impl Manifest {
    pub fn file_policy(&self) -> FilePolicy {
        match &self.storage {
            Storage::Managed(v) => v.clone(),
            // v1 accepted per-space files. Only the offline importer can load its
            // record, and a v3 candidate must retain its storage.
            Storage::Legacy(_) => FilePolicy {
                files: self.manifest_version == 1,
                ..Default::default()
            },
        }
    }
    pub fn schema(&self) -> Option<u32> {
        self.database.as_ref().map(|d| d.schema_version)
    }
    pub fn can_rollback_to(&self, old: &Self) -> bool {
        self.data_version == old.data_version
            && self.schema() == old.schema()
            && self.manifest_version == old.manifest_version
            && self.file_policy().files == old.file_policy().files
    }
    pub(crate) fn validate_resources(&self) -> Result<()> {
        match (&self.storage, self.manifest_version) {
            (Storage::Managed(f), 3) => {
                ensure!(
                    self.min_reign >= semver::Version::parse("0.5.0-pre.1")?,
                    "v3 要求 Reign 0.5.0-pre.1 或更新版本"
                );
                ensure!(
                    if f.files {
                        f.backend.as_deref() == Some("s3")
                    } else {
                        f.backend.is_none()
                    },
                    "持久文件必须声明 backend = \"s3\""
                );
                for (enabled, lim) in [(f.files, f.max_size_mb), (f.cache, f.cache_max_mb)] {
                    ensure!(
                        lim.is_none_or(|mb| enabled && (1..=16_777_216).contains(&mb)),
                        "存储配额无效"
                    );
                }
            }
            _ => anyhow::bail!("清单版本与存储声明不匹配"),
        }
        ensure!(
            self.migrate_from
                .iter()
                .all(|n| *n > 0 && *n < self.data_version)
                && self.migrate_from.iter().collect::<BTreeSet<_>>().len()
                    == self.migrate_from.len(),
            "migrate_from 只允许列出不重复的旧数据版本"
        );
        if let Some(db) = &self.database {
            ensure!(
                db.engine == "postgresql" && (1..=i32::MAX as u32).contains(&db.schema_version),
                "仅支持带正整数结构版本的 PostgreSQL 数据库"
            );
        }
        ensure!(
            self.logging.is_none_or(Logging::valid),
            "日志保留天数或容量超出范围"
        );
        ensure!(self.config.len() <= 32, "配置项过多");
        for (key, f) in &self.config {
            ensure!(
                (1..=48).contains(&key.len())
                    && key.as_bytes()[0].is_ascii_lowercase()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    && valid_name(&f.label),
                "配置键或标签无效"
            );
            ensure!(
                (f.kind == Kind::Integer || (f.min.is_none() && f.max.is_none()))
                    && f.min.zip(f.max).is_none_or(|(a, b)| a <= b),
                "整数范围无效"
            );
            if f.kind == Kind::Choice {
                ensure!(
                    (1..=32).contains(&f.choices.len())
                        && f.choices.iter().collect::<BTreeSet<_>>().len() == f.choices.len()
                        && f.choices.iter().all(|s| valid_name(s)),
                    "枚举配置选项无效"
                );
            } else {
                ensure!(f.choices.is_empty(), "只有枚举项可声明选项");
            }
            if f.kind == Kind::Secret {
                ensure!(f.default.is_null(), "服务包不能包含密钥默认值");
            } else {
                ensure!(f.accepts(&f.default), "配置默认值无效");
                ensure!(
                    ![
                        "password",
                        "secret",
                        "credential",
                        "token",
                        "private_key",
                        "api_key"
                    ]
                    .iter()
                    .any(|k| key.contains(k)),
                    "凭据类配置必须使用 secret 类型"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB: &str = include_str!("../../../examples/relay-lab/service.toml");

    #[test]
    fn old_manifest_does_not_silently_enable_resources() -> Result<()> {
        let mut m: Manifest = toml::from_str(LAB)?;
        m.validate_resources()?;
        assert_eq!(m.schema(), Some(1));
        m.manifest_version = 1;
        assert!(m.validate_resources().is_err());
        m.storage = Storage::Legacy("service".into());
        assert!(m.validate_resources().is_err());
        m.logging = None;
        m.database = None;
        m.config.clear();
        m.audit = None;
        assert!(m.validate_resources().is_err());
        let encoded = serde_json::to_string(&m)?;
        assert!(encoded.contains(r#""storage":"service""#));
        assert!(!encoded.contains("database"));
        assert!(!encoded.contains("config"));
        assert!(!m.can_rollback_to(&toml::from_str(LAB)?));
        Ok(())
    }
    #[test]
    fn signed_limits_and_types_are_strict() {
        for (old, new) in [
            ("0.5.0-pre.1", "0.4.0-pre.1"),
            ("schema_version = 1", "schema_version = 0"),
            ("engine = \"postgresql\"", "engine = \"sqlite\""),
            ("backend = \"s3\"", "backend = \"local\""),
            ("[storage]", "[storage]\nroot = \"/host\""),
            ("files = true", "files = false"),
            ("max_size_mb = 32", "max_size_mb = 0"),
            ("cache_max_mb = 4", "cache_max_mb = 18446744073709551615"),
            ("retention_days = 14", "retention_days = 500"),
            ("default = 32768", "default = 4"),
            ("default = false", "default = \"false\""),
            ("choices = [\"compact\", \"pretty\"]", "choices = [\"bad\"]"),
            (
                "kind = \"secret\"",
                "kind = \"secret\"\ndefault = \"never\"",
            ),
        ] {
            assert!(LAB.contains(old));
            let value = toml::from_str::<Manifest>(&LAB.replace(old, new));
            assert!(
                !value.is_ok_and(|m| m.validate_resources().is_ok()),
                "{new}"
            );
        }
    }
}
