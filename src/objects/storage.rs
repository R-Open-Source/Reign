// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! One object store per instance. Web enrollment is committed only after a
//! successful probe. Neither service processes nor backups receive its keys.
use super::Objects;
use crate::{
    Shared, audit,
    auth::{Session, secret},
    config::{optional_secret, required_secret},
    db::Db,
    error::Error,
    manager::{resources, store},
};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use object_store::{
    Certificate, ClientOptions, ObjectStoreExt,
    aws::{AmazonS3, AmazonS3Builder},
    path::Path as Key,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Semaphore};
use zeroize::{Zeroize, Zeroizing};

pub async fn prepare(db: &Db) -> Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS reign_storage (
           id INT PRIMARY KEY CHECK (id=1), sealed TEXT NOT NULL
         )",
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct External {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access: String,
    pub secret: String,
}

impl Drop for External {
    fn drop(&mut self) {
        self.access.zeroize();
        self.secret.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Selection {
    Builtin,
    External(External),
}

pub(super) struct Active {
    pub(super) client: AmazonS3,
    info: Summary,
}

pub struct Summary {
    pub builtin: bool,
    pub bucket: String,
    pub region: String,
    pub endpoint: String,
    pub from_deployment: bool,
    last_probe: AtomicI64,
}

impl Summary {
    /// A redirect query alone must never be enough to report success.
    pub fn verified_recently(&self) -> bool {
        let at = self.last_probe.load(Ordering::Relaxed);
        (0..300).contains(&(chrono::Utc::now().timestamp() - at))
    }
}

fn bundled_dir() -> Option<PathBuf> {
    std::env::var_os("REIGN_BUNDLED_S3")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub fn builtin_available() -> bool {
    bundled_dir().is_some()
}

pub fn allow_http() -> bool {
    std::env::var("REIGN_S3_ALLOW_HTTP").as_deref() == Ok("1")
}

fn builtin() -> Result<External> {
    let dir = bundled_dir().context("部署中未启用内置 RustFS")?;
    let read = |name: &str| -> Result<String> {
        let path = dir.join(name);
        let meta = path.symlink_metadata()?;
        ensure!(meta.is_file() && meta.len() <= 128, "内置存储凭据文件无效");
        let text = fs::read_to_string(path)?;
        Ok(text.trim_end_matches(['\r', '\n']).to_owned())
    };
    Ok(External {
        endpoint: "http://rustfs:9000".into(),
        bucket: "reign-private".into(),
        region: "us-east-1".into(),
        access: read("access")?,
        secret: read("secret")?,
    })
}

fn deployment() -> Result<Option<Selection>> {
    let bucket = optional_secret("REIGN_S3_BUCKET")?;
    match std::env::var("REIGN_STORAGE_MODE").as_deref().unwrap_or("") {
        "builtin" => {
            ensure!(bucket.is_none(), "内置 RustFS 与外部 S3 参数不能同时指定");
            return Ok(Some(Selection::Builtin));
        }
        "" | "choose" | "external" => {}
        _ => anyhow::bail!("REIGN_STORAGE_MODE 仅支持 choose、builtin 或 external"),
    }
    let Some(bucket) = bucket else {
        return Ok(None);
    };
    Ok(Some(Selection::External(External {
        bucket,
        endpoint: required_secret("REIGN_S3_ENDPOINT")?,
        region: optional_secret("REIGN_S3_REGION")?.unwrap_or_else(|| "us-east-1".into()),
        access: required_secret("REIGN_S3_ACCESS_KEY")?,
        secret: required_secret("REIGN_S3_SECRET_KEY")?,
    })))
}

fn valid_endpoint(input: &str, http: bool) -> bool {
    let Some((_, authority)) = input.split_once("://") else {
        return false;
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains(['/', '@']) {
        return false;
    }
    let Ok(url) = url::Url::parse(input) else {
        return false;
    };
    (url.scheme() == "https" || http && url.scheme() == "http")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path() == "/"
        && !input
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
}

impl Selection {
    fn build(&self, deployment: bool) -> Result<Active> {
        let builtin_mode = matches!(self, Selection::Builtin);
        let local;
        let params = match self {
            Self::Builtin => {
                local = builtin()?;
                &local
            }
            Self::External(p) => p,
        };
        let http = builtin_mode || allow_http();
        ensure!(
            valid_endpoint(&params.endpoint, http),
            "S3 需要 HTTPS 根地址，隔离网络可显式设置 REIGN_S3_ALLOW_HTTP=1"
        );
        ensure!(
            !params.access.is_empty() && !params.secret.is_empty() && !params.bucket.is_empty(),
            "缺少 S3 连接参数"
        );
        if !deployment {
            ensure!(
                (3..=63).contains(&params.bucket.len())
                    && params.bucket.bytes().all(|c| c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || b".-".contains(&c))
                    && !params.bucket.contains("..")
                    && !params.bucket.starts_with(['.', '-'])
                    && !params.bucket.ends_with(['.', '-'])
                    && (1..=64).contains(&params.region.len())
                    && params
                        .region
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    && params.access.len() <= 256
                    && params.secret.len() <= 4096
                    && params.endpoint.len() <= 2048
                    && !params
                        .access
                        .chars()
                        .chain(params.secret.chars())
                        .any(char::is_control),
                "无效的 S3 参数"
            );
        }
        let mut options = ClientOptions::new().with_allow_http(http);
        if !builtin_mode
            && let Some(path) = std::env::var_os("REIGN_S3_CA_FILE").filter(|p| !p.is_empty())
        {
            ensure!(
                params.endpoint.starts_with("https://"),
                "S3 自定义 CA 必须配合 HTTPS 端点"
            );
            let certs =
                Certificate::from_pem_bundle(&fs::read(path).context("无法读取 S3 CA 证书")?)
                    .context("无效的 S3 CA 证书")?;
            ensure!(!certs.is_empty(), "S3 CA 文件没有证书");
            for cert in certs {
                options = options.with_root_certificate(cert);
            }
        }
        let endpoint = params.endpoint.trim_end_matches('/');
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(&params.bucket)
            .with_endpoint(endpoint)
            .with_region(&params.region)
            .with_client_options(options)
            .with_virtual_hosted_style_request(false)
            .with_access_key_id(&params.access)
            .with_secret_access_key(&params.secret);
        if deployment
            && !builtin_mode
            && let Some(token) = optional_secret("REIGN_S3_SESSION_TOKEN")?
        {
            builder = builder.with_token(token);
        }
        let client = builder
            .build()
            .map_err(|_| anyhow::anyhow!("无效的 S3 配置"))?;
        Ok(Active {
            client,
            info: Summary {
                builtin: builtin_mode,
                bucket: params.bucket.clone(),
                region: params.region.clone(),
                endpoint: endpoint.into(),
                from_deployment: deployment,
                last_probe: AtomicI64::new(0),
            },
        })
    }
}

// Do not expose provider error bodies, signed URLs or credentials to the UI.
async fn probe(client: &AmazonS3, prefix: &str) -> Result<(), &'static str> {
    let key = Key::from(format!("{prefix}/probes/{}", secret()));
    let payload = bytes::Bytes::from(secret());
    let limit = Duration::from_secs(12);
    let wrote = tokio::time::timeout(limit, client.put(&key, payload.clone().into())).await;
    if !matches!(wrote, Ok(Ok(_))) {
        if wrote.is_err() {
            let _ = tokio::time::timeout(limit, client.delete(&key)).await;
        }
        return Err("无法写入测试文件，请核对端点、桶名、区域和访问权限。");
    }
    let read = tokio::time::timeout(limit, async {
        let mut stream = client.get(&key).await?.into_stream();
        let mut offset = 0;
        while let Some(chunk) = stream.try_next().await? {
            if !payload[offset..].starts_with(&chunk) {
                return Ok::<_, object_store::Error>(false);
            }
            offset += chunk.len();
        }
        Ok(offset == payload.len())
    })
    .await;
    if !matches!(
        tokio::time::timeout(limit, client.delete(&key)).await,
        Ok(Ok(()))
    ) {
        return Err("无法清理测试文件，请检查删除对象的权限。");
    }
    if !matches!(read, Ok(Ok(true))) {
        return Err("测试文件回读失败，请检查读取对象的权限。");
    }
    Ok(())
}

impl Objects {
    pub async fn load(db: &Db, volume: &str, root: &Path) -> Result<Self> {
        ensure!(store::safe_data_id(volume), "无效的存储命名空间");
        let prefix = format!("reign/{volume}");
        let configured = deployment()?;
        // Before the first Serve (including an offline import) older databases
        // have no web-enrollment table. Never create it from a diagnostic CLI.
        let has_table: bool =
            sqlx::query_scalar("SELECT to_regclass('public.reign_storage') IS NOT NULL")
                .fetch_one(&db.pool)
                .await?;
        let stored: Option<String> = if has_table {
            sqlx::query_scalar("SELECT sealed FROM reign_storage WHERE id=1")
                .fetch_optional(&db.pool)
                .await?
        } else {
            None
        };
        let active = OnceLock::new();
        if let Some(sealed) = stored {
            let key = resources::Key::existing(root)?;
            let raw = Zeroizing::new(key.open("reign", &prefix, &sealed)?);
            let selected: Selection =
                serde_json::from_str(&raw).map_err(|_| anyhow::anyhow!("存储配置损坏"))?;
            ensure!(
                configured.is_none()
                    || matches!(
                        (&configured, &selected),
                        (Some(Selection::Builtin), Selection::Builtin)
                    ),
                "已在管理页启用对象存储，请保留原存储配置，迁移请使用备份恢复"
            );
            let _ = active.set(selected.build(false)?);
        } else if let Some(params) = configured {
            let _ = active.set(params.build(true)?);
        }
        Ok(Self {
            db: db.clone(),
            active: Arc::new(active),
            prefix,
            work: root.join("work"),
            io: Arc::new(Semaphore::new(8)),
            setup: Arc::new(Mutex::new(())),
        })
    }

    pub fn storage(&self) -> Option<&Summary> {
        self.active.get().map(|a| &a.info)
    }

    pub async fn check(&self) -> Result<()> {
        probe(self.client()?, &self.prefix)
            .await
            .map_err(anyhow::Error::msg)
    }

    pub async fn configure(
        app: &Shared,
        admin: &Session,
        selection: Option<Selection>,
    ) -> crate::error::Result<Result<(), &'static str>> {
        let objects = &app.objects;
        let _guard = objects
            .setup
            .try_lock()
            .map_err(|_| Error::bad("正在检查存储，请稍后重试。"))?;
        let action = if selection.is_some() {
            "storage.enable"
        } else {
            "storage.check"
        };
        let candidate = if let Some(params) = &selection {
            if objects.storage().is_some() {
                return Err(Error::bad("对象存储已启用，请刷新页面。"));
            }
            if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM service_blobs)")
                .fetch_one(&app.db.pool)
                .await?
            {
                return Err(Error::bad("已有文件记录，请在部署端恢复原存储配置。"));
            }
            match params.build(false) {
                Ok(active) => Some(active),
                Err(_) => return Ok(Err("存储参数无效。请核对服务根地址、区域、桶名和密钥。")),
            }
        } else {
            None
        };
        let target = candidate
            .as_ref()
            .or_else(|| objects.active.get())
            .ok_or(Error::bad("请先配置对象存储。"))?;
        let checked = probe(&target.client, &objects.prefix).await;
        let mut tx = app.db.pool.begin().await?;
        admin.check(&mut tx).await?;
        if let Some(choice) = selection
            && checked.is_ok()
        {
            let plain = Zeroizing::new(
                serde_json::to_string(&choice).map_err(|_| Error::bad("存储配置无效。"))?,
            );
            let sealed = app.managed.key.seal("reign", &objects.prefix, &plain)?;
            let saved = sqlx::query(
                "INSERT INTO reign_storage(id,sealed) VALUES(1,$1) ON CONFLICT DO NOTHING",
            )
            .bind(sealed)
            .execute(&mut *tx)
            .await?;
            if saved.rows_affected() != 1 {
                return Err(Error::bad("已有其他管理员完成配置，请刷新页面。"));
            }
        }
        audit::record(
            &mut tx,
            &admin.user.username,
            "reign",
            action,
            if checked.is_ok() { "success" } else { "failed" },
            if target.info.builtin {
                "builtin"
            } else {
                "external"
            },
        )
        .await?;
        tx.commit().await?;
        target.info.last_probe.store(
            if checked.is_ok() {
                chrono::Utc::now().timestamp()
            } else {
                0
            },
            Ordering::Relaxed,
        );
        if let Some(active) = candidate
            && checked.is_ok()
        {
            objects
                .active
                .set(active)
                .map_err(|_| Error::bad("存储已配置，请刷新页面。"))?;
        }
        Ok(checked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_service_roots_only() {
        assert!(valid_endpoint("https://s3.example.org:9443/", false));
        assert!(valid_endpoint("https://[fd00::1]:9000", false));
        assert!(!valid_endpoint("http://rustfs:9000", false));
        assert!(valid_endpoint("http://rustfs:9000", true));
        for endpoint in [
            "https://example.org/a/..",
            "https://example.org/%2e%2e",
            "https:///example.org",
            "https://example.org//",
            "https://a:b@example.org",
            "https://@example.org",
            "https://example.org?token",
            "https://example.org/bucket",
            "https://example.org#x",
            "file:///var/tmp",
            "https:example.org",
        ] {
            assert!(!valid_endpoint(endpoint, true), "{endpoint}");
        }
    }
}
