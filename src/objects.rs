// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! The host owns S3 credentials. Product code sees only a capability tied to
//! its authenticated process and generation. A new immutable blob is uploaded
//! before switching the logical mapping in a PostgreSQL transaction.
use crate::{
    auth::secret,
    config::{optional_secret, required_secret},
    db::Db,
    manager::{Record, store},
};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use object_store::{
    Certificate, ClientOptions, ObjectStoreExt, WriteMultipart,
    aws::{AmazonS3, AmazonS3Builder},
    path::Path as Key,
};
use reign_service::{FILE_CHUNK, ObjectInfo, ObjectRequest, Page, Usage};
use route::{Code, Stream};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::{RwLock, Semaphore},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Binding {
    pub service: String,
    pub generation: String,
    pub quota: Option<u64>,
    live: Arc<RwLock<bool>>,
}
impl Binding {
    pub fn new(r: &Record) -> Option<Self> {
        let f = r.active.manifest.file_policy();
        f.files.then(|| Self {
            service: r.active.id().into(),
            generation: r.data_id.clone(),
            quota: f.max_size_mb.map(|m| m << 20),
            live: Arc::new(RwLock::new(true)),
        })
    }
    pub async fn close(&self) {
        *self.live.write().await = false;
    }
}
#[derive(Clone)]
pub struct Objects {
    db: Db,
    client: Option<Arc<AmazonS3>>,
    prefix: String,
    work: PathBuf,
    io: Arc<Semaphore>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Blob {
    pub id: String,
    pub service: String,
    pub path: String,
    pub info: ObjectInfo,
}
type DbObject = (String, String, String, i64, i64, String, String);
impl TryFrom<DbObject> for Blob {
    type Error = anyhow::Error;
    fn try_from((id, service, path, n, stored_bytes, codec, sha256): DbObject) -> Result<Self> {
        let info = ObjectInfo {
            size: u64::try_from(n)?,
            stored_bytes: u64::try_from(stored_bytes)?,
            codec,
            sha256,
        };
        let obj = Self {
            id,
            service,
            path,
            info,
        };
        obj.validate()?;
        Ok(obj)
    }
}
impl Blob {
    fn validate(&self) -> Result<()> {
        ensure!(
            store::safe_data_id(&self.id)
                && reign_package::valid_id(&self.service)
                && self.path == format!("{}/{}", self.service, self.id)
                && match self.info.codec.as_str() {
                    "identity" => self.info.stored_bytes == self.info.size,
                    "zstd" => self.info.stored_bytes > 0,
                    _ => false,
                }
                && self.info.sha256.len() == 64
                && self.info.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                && self.info.stored_bytes <= self.info.size
                && self.info.size <= MAX_OBJECT,
            "无效 S3 对象记录"
        );
        Ok(())
    }
}
const MAX_OBJECT: u64 = 5 * 1024 * 1024 * 1024 * 1024;

impl Objects {
    pub fn load(db: &Db, volume: &str, root: &Path) -> Result<Self> {
        ensure!(store::safe_data_id(volume), "无效的存储命名空间");
        let mut value = Self {
            db: db.clone(),
            client: None,
            prefix: format!("reign/{volume}"),
            work: root.join("work"),
            io: Arc::new(Semaphore::new(8)),
        };
        let Some(bucket) = optional_secret("REIGN_S3_BUCKET")? else {
            return Ok(value);
        };
        let endpoint = required_secret("REIGN_S3_ENDPOINT")?;
        let url = url::Url::parse(&endpoint).context("无效 S3 地址")?;
        let http = std::env::var("REIGN_S3_ALLOW_HTTP").as_deref() == Ok("1");
        ensure!(
            (url.scheme() == "https" || http && url.scheme() == "http")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && url.path() == "/",
            "S3 需要 HTTPS 地址，隔离网络可显式设置 REIGN_S3_ALLOW_HTTP=1"
        );
        let secret = Zeroizing::new(required_secret("REIGN_S3_SECRET_KEY")?);
        let mut options = ClientOptions::new().with_allow_http(url.scheme() == "http" && http);
        if let Some(path) = std::env::var_os("REIGN_S3_CA_FILE").filter(|p| !p.is_empty()) {
            ensure!(url.scheme() == "https", "S3 自定义 CA 必须配合 HTTPS 端点");
            let certs =
                Certificate::from_pem_bundle(&fs::read(path).context("无法读取 S3 CA 证书")?)
                    .context("无效的 S3 CA 证书")?;
            ensure!(!certs.is_empty(), "S3 CA 文件没有证书");
            for cert in certs {
                options = options.with_root_certificate(cert);
            }
        }
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(bucket)
            .with_endpoint(endpoint.trim_end_matches('/'))
            .with_region(optional_secret("REIGN_S3_REGION")?.unwrap_or_else(|| "us-east-1".into()))
            .with_client_options(options)
            .with_virtual_hosted_style_request(false)
            .with_access_key_id(required_secret("REIGN_S3_ACCESS_KEY")?)
            .with_secret_access_key(secret.as_str());
        if let Some(token) = optional_secret("REIGN_S3_SESSION_TOKEN")? {
            builder = builder.with_token(token);
        }
        value.client = Some(Arc::new(
            builder
                .build()
                .map_err(|_| anyhow::anyhow!("无效的 S3 配置"))?,
        ));
        Ok(value)
    }
    pub fn require_bucket(&self) -> Result<()> {
        self.client().map(|_| ())
    }
    fn client(&self) -> Result<&AmazonS3> {
        self.client
            .as_deref()
            .context("请在 Reign 配置私有的 S3 存储桶")
    }
    fn key(&self, b: &Blob) -> Result<Key> {
        b.validate()?;
        Ok(Key::from(format!("{}/{}", self.prefix, b.path)))
    }
    pub async fn check(&self) -> Result<()> {
        let bucket = self.client()?;
        let key = Key::from(format!("{}/probes/{}", self.prefix, secret()));
        bucket
            .put(&key, bytes::Bytes::from_static(b"reign").into())
            .await
            .context("无法写入 S3")?;
        let read = bucket.get(&key).await;
        let success = if let Ok(get) = read {
            get.bytes().await.is_ok_and(|v| v.as_ref() == b"reign")
        } else {
            false
        };
        bucket.delete(&key).await.context("无法清理 S3 测试对象")?;
        ensure!(success, "S3 回读失败");
        Ok(())
    }
    pub async fn check_quota(&self, r: &Record) -> Result<()> {
        let Some(binding) = Binding::new(r) else {
            return Ok(());
        };
        self.client()?;
        let n = self.usage(&binding).await?;
        ensure!(
            n.quota.is_none_or(|limit| n.bytes <= limit),
            "服务文件超出新版本限额"
        );
        Ok(())
    }
    pub async fn usage(&self, b: &Binding) -> Result<Usage> {
        let (raw, stored) = sqlx::query_as::<_, (i64, i64)>(
            "SELECT logical_bytes,stored_bytes FROM service_file_usage
             WHERE service_id=$1 AND data_id=$2",
        )
        .bind(&b.service)
        .bind(&b.generation)
        .fetch_optional(&self.db.pool)
        .await?
        .unwrap_or_default();
        Ok(Usage {
            bytes: raw.try_into()?,
            stored_bytes: stored.try_into()?,
            quota: b.quota,
        })
    }
    pub async fn copy_refs(&self, service: &str, from: &str, to: &str) -> Result<()> {
        sqlx::query("INSERT INTO service_files(service_id,data_id,space,file_key,blob_id)
            SELECT service_id,$3,space,file_key,blob_id FROM service_files WHERE service_id=$1 AND data_id=$2")
            .bind(service).bind(from).bind(to).execute(&self.db.pool).await?;
        Ok(())
    }
    /// Only delete immutable objects explicitly recorded by this installation.
    /// Unmapped pending transfers can only be reaped after a supervisor restart.
    pub async fn gc(&self, startup: bool) -> Result<()> {
        let Some(client) = self.client.as_deref() else {
            return Ok(());
        };
        let mut cursor = String::new();
        loop {
            let rows = sqlx::query_as::<_, DbObject>(
                "SELECT id,service_id,object_path,logical_bytes,stored_bytes,codec,sha256
                 FROM service_blobs b WHERE ($1 OR NOT b.pending)
                 AND NOT EXISTS (SELECT FROM service_files f WHERE f.blob_id=b.id)
                 AND id>$2 ORDER BY id LIMIT 256",
            )
            .bind(startup)
            .bind(&cursor)
            .fetch_all(&self.db.pool)
            .await?;
            let next = rows.len() == 256;
            for row in rows {
                let blob = Blob::try_from(row)?;
                cursor.clone_from(&blob.id);
                match client.delete(&self.key(&blob)?).await {
                    Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
                    Err(_) => continue,
                }
                sqlx::query("DELETE FROM service_blobs b WHERE id=$1 AND NOT EXISTS(SELECT FROM service_files f WHERE f.blob_id=b.id)")
                .bind(&blob.id).execute(&self.db.pool).await?;
            }
            if !next || !startup {
                break;
            }
        }
        Ok(())
    }
    pub async fn find(&self, b: &Binding, space: &str, key: &str) -> Result<Option<Blob>> {
        let row = sqlx::query_as::<_, DbObject>(
            "SELECT b.id,b.service_id,b.object_path,b.logical_bytes,b.stored_bytes,b.codec,b.sha256
             FROM service_files f JOIN service_blobs b ON b.id=f.blob_id AND b.service_id=f.service_id
             WHERE f.service_id=$1 AND f.data_id=$2 AND f.space=$3 AND f.file_key=$4 AND NOT b.pending",
        ).bind(&b.service).bind(&b.generation).bind(space).bind(key).fetch_optional(&self.db.pool).await?;
        row.map(Blob::try_from).transpose()
    }
    /// Page by key rather than keeping an entire bucket manifest or a
    /// database connection alive while transferring a large offline archive.
    pub async fn archive_files(&self, folder: &Path, import: bool) -> Result<()> {
        // The counters are backed up with the mappings. Never publish an
        // inconsistent quota table, even when the archive checksum matches.
        let mismatch=sqlx::query_scalar::<_,bool>(
            "WITH actual AS (
               SELECT f.service_id,f.data_id,count(*) AS objects,
                      sum(b.logical_bytes) AS logical_bytes,sum(b.stored_bytes) AS stored_bytes
               FROM service_files f JOIN service_blobs b ON b.id=f.blob_id
               WHERE NOT b.pending AND b.service_id=f.service_id GROUP BY f.service_id,f.data_id
             )
             SELECT EXISTS (SELECT FROM actual a FULL JOIN service_file_usage u USING(service_id,data_id)
                 WHERE (u.objects,u.logical_bytes,u.stored_bytes)
                       IS DISTINCT FROM (a.objects,a.logical_bytes,a.stored_bytes))",
        ).fetch_one(&self.db.pool).await?;
        ensure!(!mismatch, "文件索引和存储用量不一致");
        let mut after = String::new();
        loop {
            let rows = sqlx::query_as::<_, DbObject>(
                "SELECT id,service_id,object_path,logical_bytes,stored_bytes,codec,sha256
                    FROM service_blobs b WHERE NOT pending AND id>$1
                    AND EXISTS(SELECT FROM service_files f WHERE f.blob_id=b.id)
                    ORDER BY id LIMIT 256",
            )
            .bind(&after)
            .fetch_all(&self.db.pool)
            .await?;
            if rows.is_empty() {
                return Ok(());
            }
            for row in rows {
                let blob = Blob::try_from(row)?;
                let file = folder.join(&blob.id);
                if import {
                    self.import_blob(&blob, &file).await?;
                } else {
                    self.export_blob(&blob, &file).await?;
                }
                after = blob.id;
            }
        }
    }
    async fn upload(&self, blob: &Blob, mut file: tokio::fs::File) -> Result<()> {
        let key = self.key(blob)?;
        let store = self.client()?;
        file.rewind().await?;
        ensure!(
            file.metadata().await?.len() == blob.info.stored_bytes,
            "待上传对象长度变化"
        );
        if blob.info.stored_bytes < 8 * 1024 * 1024 {
            let mut v = Vec::new();
            file.read_to_end(&mut v).await?;
            store.put(&key, v.into()).await?;
        } else {
            // No more than 10,000 parts. Cap parallel buffers per upload.
            let chunk = blob.info.stored_bytes.div_ceil(9900).max(8 * 1024 * 1024) as usize;
            let mut upload =
                WriteMultipart::new_with_chunk_size(store.put_multipart(&key).await?, chunk);
            let mut buf = vec![0; FILE_CHUNK];
            let written: Result<()> = async {
                loop {
                    let n = file.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    upload
                        .wait_for_capacity(if chunk > 16 * 1024 * 1024 { 1 } else { 2 })
                        .await?;
                    upload.write(&buf[..n]);
                }
                Ok(())
            }
            .await;
            if let Err(e) = written {
                let _ = upload.abort().await;
                return Err(e);
            }
            upload.finish().await?;
        }
        Ok(())
    }
    async fn download(&self, b: &Blob, mut out: tokio::fs::File) -> Result<tokio::fs::File> {
        let mut parts = self.client()?.get(&self.key(b)?).await?.into_stream();
        let mut size = 0;
        while let Some(data) = parts.try_next().await? {
            size += data.len() as u64;
            ensure!(size <= b.info.stored_bytes, "S3 返回超长内容");
            out.write_all(&data).await?;
        }
        ensure!(size == b.info.stored_bytes, "S3 文件不完整");
        out.flush().await?;
        out.rewind().await?;
        Ok(out)
    }
    /// Backups hold compressed bytes, verified using the original digest.
    async fn export_blob(&self, blob: &Blob, dest: &Path) -> Result<()> {
        let out = tokio::fs::File::from_std(fs::File::create_new(dest)?);
        let file = self.download(blob, out).await?;
        file.sync_all().await?;
        let info = blob.info.clone();
        let input = file.into_std().await;
        tokio::task::spawn_blocking(move || check(input, &info, std::io::sink())).await??;
        Ok(())
    }
    async fn import_blob(&self, blob: &Blob, path: &Path) -> Result<()> {
        let mut file = fs::File::open(path)?;
        let info = blob.info.clone();
        file = tokio::task::spawn_blocking(move || -> Result<_> {
            check(&mut file, &info, std::io::sink())?;
            file.rewind()?;
            Ok(file)
        })
        .await??;
        self.upload(blob, tokio::fs::File::from_std(file)).await
    }
    pub async fn store_file(
        &self,
        b: &Binding,
        space: &str,
        key: &str,
        source: fs::File,
    ) -> Result<ObjectInfo> {
        let work = self.work.clone();
        let (info, file) = tokio::task::spawn_blocking(move || compress(&work, source)).await??;
        ensure!(
            b.quota.is_none_or(|limit| info.size <= limit),
            "S3 文件配额不足"
        );
        let id = secret();
        let blob = Blob {
            id: id.clone(),
            service: b.service.clone(),
            path: format!("{}/{id}", b.service),
            info: info.clone(),
        };
        // Journal the immutable key before upload so interruptions can be collected.
        sqlx::query(
            "INSERT INTO service_blobs(id,service_id,object_path,logical_bytes,stored_bytes,codec,sha256)
             VALUES($1,$2,$3,$4,$5,$6,$7)",
        )
        .bind(&id).bind(&b.service).bind(&blob.path)
        .bind(i64::try_from(info.size)?).bind(i64::try_from(info.stored_bytes)?)
        .bind(&info.codec).bind(&info.sha256).execute(&self.db.pool).await?;
        let result = async {
            self.upload(&blob,tokio::fs::File::from_std(file)).await?;
            let active = b.live.read().await;
            ensure!(*active,"实例已停止");
            let mut tx = self.db.pool.begin().await?;
            sqlx::query("UPDATE service_blobs SET pending=false WHERE id=$1")
                .bind(&id).execute(&mut *tx).await?;
            sqlx::query(
                "INSERT INTO service_files(service_id,data_id,space,file_key,blob_id)
                 VALUES($1,$2,$3,$4,$5)
                 ON CONFLICT(service_id,data_id,space,file_key) DO UPDATE SET blob_id=excluded.blob_id",
            )
            .bind(&b.service).bind(&b.generation).bind(space).bind(key).bind(&id)
            .execute(&mut *tx).await?;
            if let Some(limit) = b.quota {
                // The accounting trigger locks the generation's counter until
                // commit. Rolling back an over-quota put restores the old key.
                let used = sqlx::query_scalar::<_, i64>(
                    "SELECT logical_bytes FROM service_file_usage WHERE service_id=$1 AND data_id=$2",
                )
                .bind(&b.service)
                .bind(&b.generation)
                .fetch_one(&mut *tx)
                .await?;
                if u64::try_from(used)? > limit {
                    return Err(Code::TooLarge.into());
                }
            }
            tx.commit().await?;
            Ok(info)
        }.await;
        if result.is_err() {
            let _ = sqlx::query("UPDATE service_blobs SET pending=false WHERE id=$1")
                .bind(&id)
                .execute(&self.db.pool)
                .await;
        }
        result
    }
}

fn compress(work: &Path, mut input: fs::File) -> Result<(ObjectInfo, fs::File)> {
    input.rewind()?;
    let mut encoder = zstd::stream::write::Encoder::new(tempfile::tempfile_in(work)?, 3)?;
    encoder.include_checksum(true)?;
    let mut h = Sha256::new();
    let mut buf = vec![0; FILE_CHUNK];
    let mut size = 0;
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        ensure!(size <= MAX_OBJECT, "超出 S3 对象上限");
        h.update(&buf[..n]);
        encoder.write_all(&buf[..n])?;
    }
    let compressed = encoder.finish()?;
    let n = compressed.metadata()?.len();
    // A file may itself be a JPEG, ZIP, EPUB or encrypted archive.
    let (codec, mut selected, stored) = if n + 32 < size && n * 100 <= size * 97 {
        ("zstd", compressed, n)
    } else {
        ("identity", input, size)
    };
    selected.rewind()?;
    let info = ObjectInfo {
        size,
        stored_bytes: stored,
        codec: codec.into(),
        sha256: format!("{:x}", h.finalize()),
    };
    Ok((info, selected))
}
fn check(input: impl Read, info: &ObjectInfo, mut out: impl Write) -> Result<()> {
    let reader: Box<dyn Read + '_> = match info.codec.as_str() {
        "identity" => Box::new(input),
        "zstd" => {
            let mut decoder = zstd::stream::read::Decoder::new(input)?;
            decoder.window_log_max(25)?;
            Box::new(decoder)
        }
        _ => anyhow::bail!("不支持的对象编码"),
    };
    ensure!(info.size <= MAX_OBJECT, "超出对象上限");
    let mut reader = reader.take(info.size + 1);
    let mut h = Sha256::new();
    let mut size = 0;
    let mut buf = vec![0; FILE_CHUNK];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        ensure!(size <= info.size, "解压长度超出声明");
        h.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    ensure!(
        size == info.size && format!("{:x}", h.finalize()) == info.sha256,
        "S3 对象完整性检查失败"
    );
    Ok(())
}

impl Objects {
    pub async fn dispatch(&self, b: &Binding, s: &mut Stream) -> route::Result<()> {
        let _slot = self
            .io
            .clone()
            .try_acquire_owned()
            .map_err(|_| Code::Busy)?;
        let header = s.recv().await?.ok_or(Code::InvalidArgument)?;
        if header.len() > 2048 {
            return Err(Code::InvalidArgument);
        }
        let req: ObjectRequest =
            serde_json::from_slice(&header).map_err(|_| Code::InvalidArgument)?;
        if !req.valid() {
            return Err(Code::InvalidArgument);
        }
        if !matches!(req, ObjectRequest::Put { .. }) && s.recv().await?.is_some() {
            return Err(Code::InvalidArgument);
        }
        self.execute(b, req, s).await.map_err(|e| {
            if let Some(code) = e.downcast_ref::<Code>() {
                *code
            } else {
                // Never include object names, client credentials or upstream error text.
                eprintln!(
                    "服务 {} 的对象操作失败，请检查 S3、配额与存储完整性",
                    b.service
                );
                Code::Unavailable
            }
        })
    }
    async fn execute(&self, b: &Binding, request: ObjectRequest, s: &mut Stream) -> Result<()> {
        match request {
            ObjectRequest::Usage => s.send(serde_json::to_vec(&self.usage(b).await?)?).await?,
            ObjectRequest::List { space, after } => {
                let mut keys:Vec<String>=sqlx::query_scalar("SELECT file_key FROM service_files WHERE service_id=$1 AND data_id=$2
                    AND space=$3 AND file_key COLLATE \"C\">$4 ORDER BY file_key COLLATE \"C\" LIMIT 129")
                    .bind(&b.service).bind(&b.generation).bind(space).bind(after.unwrap_or_default()).fetch_all(&self.db.pool).await?;
                let more = keys.len() > 128;
                keys.truncate(128);
                s.send(serde_json::to_vec(&Page { keys, more })?).await?;
            }
            ObjectRequest::Remove { space, key } => {
                let guard = b.live.read().await;
                ensure!(*guard, "服务已停用");
                let result=sqlx::query("DELETE FROM service_files WHERE service_id=$1 AND data_id=$2 AND space=$3 AND file_key=$4")
                    .bind(&b.service).bind(&b.generation).bind(space).bind(key).execute(&self.db.pool).await?;
                drop(guard);
                s.send(serde_json::to_vec(&(result.rows_affected() > 0))?)
                    .await?;
            }
            ObjectRequest::Get { space, key } => {
                let Some(blob) = self.find(b, &space, &key).await? else {
                    s.send("null").await?;
                    return Ok(());
                };
                let encoded = self
                    .download(
                        &blob,
                        tokio::fs::File::from_std(tempfile::tempfile_in(&self.work)?),
                    )
                    .await?
                    .into_std()
                    .await;
                let info = blob.info.clone();
                let mut raw = tempfile::tempfile_in(&self.work)?;
                let mut file = tokio::fs::File::from_std(
                    tokio::task::spawn_blocking(move || -> Result<_> {
                        check(encoded, &info, &mut raw)?;
                        raw.rewind()?;
                        Ok(raw)
                    })
                    .await??,
                );
                s.send(serde_json::to_vec(&blob.info)?).await?;
                let mut buf = vec![0; FILE_CHUNK];
                loop {
                    let n = file.read(&mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    s.send(buf[..n].to_vec()).await?;
                }
            }
            ObjectRequest::Put { space, key } => {
                let mut tmp = tokio::fs::File::from_std(tempfile::tempfile_in(&self.work)?);
                let mut n = 0u64;
                loop {
                    let part = s.recv().await?.ok_or(Code::InvalidArgument)?;
                    if part.is_empty() {
                        break;
                    }
                    ensure!(part.len() <= FILE_CHUNK, Code::TooLarge);
                    n += part.len() as u64;
                    if n > b.quota.unwrap_or(MAX_OBJECT).min(MAX_OBJECT) {
                        return Err(Code::TooLarge.into());
                    }
                    tmp.write_all(&part).await?;
                }
                if s.recv().await?.is_some() {
                    return Err(Code::InvalidArgument.into());
                }
                tmp.flush().await?;
                let meta = self
                    .store_file(b, &space, &key, tmp.into_std().await)
                    .await?;
                s.send(serde_json::to_vec(&meta)?).await?;
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transparent_zstd_is_bounded_and_falls_back_on_expansion() -> Result<()> {
        let root = tempfile::tempdir()?;
        let random: Vec<_> = (0..4096).map(|_| rand::random::<u8>()).collect();
        for (bytes, codec) in [
            (vec![b'a'; 65536], "zstd"),
            (random, "identity"),
            (Vec::new(), "identity"),
        ] {
            let mut f = tempfile::tempfile_in(root.path())?;
            f.write_all(&bytes)?;
            let (mut info, mut result) = compress(root.path(), f)?;
            assert_eq!(info.codec, codec);
            assert!(info.stored_bytes <= info.size);
            let mut out = Vec::new();
            check(&mut result, &info, &mut out)?;
            assert_eq!(out, bytes);
            result.rewind()?;
            info.size /= 2;
            info.sha256 = "0".repeat(64);
            assert!(check(result, &info, std::io::sink()).is_err());
        }
        Ok(())
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct ArchivedObject {
    space: String,
    key: String,
    blob: Blob,
}
impl Objects {
    /// A manual recovery point retains independent encoded bytes. Automatic
    /// points keep immutable S3 references without downloading the library.
    pub async fn snapshot(&self, r: &Record, id: &str, dest: &Path, manual: bool) -> Result<u64> {
        let Some(binding) = Binding::new(r) else {
            return Ok(0);
        };
        let mut cursor = (String::new(), String::new());
        let mut total = 0u64;
        let folder = dest.join("objects");
        let mut index = std::io::BufWriter::new(fs::File::create_new(dest.join("objects.ndjson"))?);
        if manual {
            fs::create_dir(&folder)?;
        } else {
            self.copy_refs(&binding.service, &binding.generation, id)
                .await?;
        }
        loop {
            let refs=sqlx::query_as::<_,(String,String,String,String,String,i64,i64,String,String,bool)>(
                "SELECT f.space,f.file_key,b.id,b.service_id,b.object_path,b.logical_bytes,b.stored_bytes,b.codec,b.sha256,b.pending
                 FROM service_files f JOIN service_blobs b ON b.id=f.blob_id
                 WHERE f.service_id=$1 AND f.data_id=$2 AND (f.space,f.file_key)>($3,$4)
                 ORDER BY f.space,f.file_key LIMIT 256")
                .bind(&binding.service).bind(&binding.generation)
                .bind(&cursor.0).bind(&cursor.1).fetch_all(&self.db.pool).await?;
            if refs.is_empty() {
                break;
            }
            for (space, key, object, service, path, logical, stored, codec, hash, pending) in refs {
                ensure!(service == binding.service && !pending, "S3 引用无效");
                let blob = Blob::try_from((object, service, path, logical, stored, codec, hash))?;
                total = total.checked_add(blob.info.size).context("备份大小溢出")?;
                if manual {
                    self.export_blob(&blob, &folder.join(&blob.id)).await?;
                }
                cursor.0.clone_from(&space);
                cursor.1.clone_from(&key);
                serde_json::to_writer(&mut index, &ArchivedObject { space, key, blob })?;
                index.write_all(b"\n")?;
            }
        }
        index.flush()?;
        index.get_ref().sync_all()?;
        if manual {
            fs::File::open(folder)?.sync_all()?;
        }
        Ok(total)
    }
    pub async fn restore_snapshot(
        &self,
        r: &Record,
        source: &Path,
        id: &str,
        manual: bool,
    ) -> Result<()> {
        use std::io::BufRead;
        let Some(binding) = Binding::new(r) else {
            return Ok(());
        };
        let mut input = std::io::BufReader::new(fs::File::open(source.join("objects.ndjson"))?);
        let mut line = String::new();
        let mut total = 0u64;
        loop {
            line.clear();
            if input.read_line(&mut line)? == 0 {
                break;
            }
            let item: ArchivedObject = serde_json::from_str(&line)?;
            item.blob.validate()?;
            ensure!(
                item.blob.service == binding.service
                    && ObjectRequest::Get {
                        space: item.space.clone(),
                        key: item.key.clone()
                    }
                    .valid(),
                "非法的备份对象"
            );
            total = total
                .checked_add(item.blob.info.size)
                .context("还原大小溢出")?;
            ensure!(
                binding.quota.is_none_or(|lim| total <= lim),
                "恢复点超过当前配额"
            );
            if manual {
                let file = source.join("objects").join(&item.blob.id);
                let mut raw = tempfile::tempfile_in(&self.work)?;
                let info = item.blob.info.clone();
                let raw = tokio::task::spawn_blocking(move || -> Result<_> {
                    check(fs::File::open(file)?, &info, &mut raw)?;
                    raw.rewind()?;
                    Ok(raw)
                })
                .await??;
                self.store_file(&binding, &item.space, &item.key, raw)
                    .await?;
            } else {
                let mut saved = binding.clone();
                saved.generation = id.into();
                let actual = self
                    .find(&saved, &item.space, &item.key)
                    .await?
                    .context("缺少恢复点对象")?;
                ensure!(
                    actual.id == item.blob.id && actual.info.sha256 == item.blob.info.sha256,
                    "文件索引已变化"
                );
                let meta = self.client()?.head(&self.key(&actual)?).await?;
                ensure!(meta.size == actual.info.stored_bytes, "S3 对象不完整");
            }
        }
        if !manual {
            self.copy_refs(&binding.service, id, &binding.generation)
                .await?;
        }
        ensure!(
            self.usage(&binding).await?.bytes == total,
            "还原后的用量与文件索引不一致"
        );
        Ok(())
    }
}
