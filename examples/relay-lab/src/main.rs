// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Disposable interoperability fixture. Not a production service or a Rift implementation.
use reign_service::{
    Audit, Bootstrap, CallContext, FileStore, LogEvent, LogLevel, Outcome, ServiceDb,
    route::{self, *},
    sqlx,
};
use std::sync::Arc;
// Exercises opaque forwarding only. There are no content keys or decryption here.
struct OpaqueEcho;
#[route::async_trait]
impl CiphertextHandler for OpaqueEcho {
    async fn dispatch_ciphertext(&self, call: Call, s: &mut Stream) -> route::Result<()> {
        if call.open.protection != Protection::EndToEnd {
            return Err(Code::Forbidden);
        }
        while let Some(msg) = s.recv().await? {
            s.send(msg).await?;
        }
        Ok(())
    }
}
#[derive(serde::Deserialize)]
struct Config {
    label: String,
    max_bytes: usize,
    output: String,
    read_only: bool,
    #[serde(default)]
    storage_probe: bool,
}
const SCHEMA_1: &str = "CREATE TABLE records(space TEXT PRIMARY KEY,file_key TEXT NOT NULL)";
const SCHEMA_2: &str = "ALTER TABLE records ADD COLUMN revision INTEGER NOT NULL DEFAULT 1";
struct Lab {
    db: ServiceDb,
    files: FileStore,
    config: Config,
    audit: Audit,
    version: String,
}
#[route::async_trait]
impl Host for Lab {
    async fn authorize(&self, _: &SessionInfo, open: &Open) -> route::Result<Admission> {
        let trusted = CallContext::from_open(open)?;
        let scope = if open.operation == "record.put" {
            "relay-lab:write"
        } else {
            "relay-lab:read"
        };
        if open.service_id != "relay-lab" || trusted.app_id != "relay-lab" || trusted.scope != scope
        {
            return Err(Code::Forbidden);
        }
        if open.operation == "echo.opaque"
            && open.mode == Mode::Bidi
            && open.codec == Codec::Bytes
            && open.protection == Protection::EndToEnd
        {
            let mut admission = Admission::new("lab", open.budget_ms);
            admission.ciphertext = Some(Arc::new(OpaqueEcho));
            return Ok(admission);
        }
        if open.protection != Protection::Transport
            || open.codec != Codec::Json
            || !matches!(
                (open.operation.as_str(), open.mode),
                ("record.get" | "record.put", Mode::Unary) | ("echo", Mode::Bidi)
            )
        {
            return Err(Code::Forbidden);
        }
        Ok(Admission::new("lab", open.budget_ms))
    }
    async fn dispatch(&self, call: Call, s: &mut Stream) -> route::Result<()> {
        let ctx = CallContext::from_open(&call.open)?;
        let space = ctx.space_id;
        if space.is_empty()
            || !space
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(Code::Forbidden);
        }
        if call.open.operation == "echo" {
            while let Some(msg) = s.recv().await? {
                s.send(msg).await?
            }
            return Ok(());
        }
        let msg = s.recv().await?.ok_or(Code::InvalidArgument)?;
        if s.recv().await?.is_some() {
            return Err(Code::InvalidArgument);
        }
        let body: serde_json::Value =
            serde_json::from_slice(&msg).map_err(|_| Code::InvalidArgument)?;
        let files = self.files.clone();
        let namespace = space.to_owned();
        let write = call.open.operation == "record.put";
        if write && self.config.read_only {
            self.audit
                .record(&ctx, "record.write", Outcome::Denied)
                .await?;
            return Err(Code::Forbidden);
        }
        let content = if self.config.output == "pretty" {
            serde_json::to_vec_pretty(&body)
        } else {
            serde_json::to_vec(&body)
        }
        .map_err(|_| Code::InvalidArgument)?;
        if write && content.len() > self.config.max_bytes {
            return Err(Code::TooLarge);
        }
        if call.cancelled.is_cancelled() {
            return Err(Code::Cancelled);
        }
        let key = ctx.request_id.to_owned();
        let value=async{
            // Serialize changes within one personal space. Upload under a new
            // key first, then atomically swap the product-side reference.
            if write{ files.put(&namespace,&key,&content[..]).await?; }
            let mut tx=self.db.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
                .bind(&namespace).execute(&mut *tx).await?;
            let previous:Option<String>=sqlx::query_scalar("SELECT file_key FROM records WHERE space=$1")
                .bind(&namespace).fetch_optional(&mut *tx).await?;
            if write{
                sqlx::query("INSERT INTO records(space,file_key) VALUES($1,$2) ON CONFLICT(space) DO UPDATE SET file_key=excluded.file_key")
                    .bind(&namespace).bind(&key).execute(&mut *tx).await?;
                tx.commit().await?;
                if let Some(old)=previous{let _=files.remove(&namespace,&old).await;}
                return Ok::<_,anyhow::Error>(body)
            }
            if let Some(old)=previous{
                let mut data=Vec::new();
                files.get(&namespace,&old,&mut data).await?.ok_or_else(||anyhow::anyhow!("missing object"))?;
                Ok(serde_json::from_slice(&data)?)
            }else{Ok(serde_json::Value::Null)}
        }.await.map_err(|_|Code::Internal)?;
        if write {
            self.audit
                .record(&ctx, "record.write", Outcome::Success)
                .await
                .map_err(|_| Code::OutcomeUnknown)?;
        }
        let _ = LogEvent::new(
            LogLevel::Info,
            if write {
                "记录已保存"
            } else {
                "记录已读取"
            },
        )
        .request(&ctx, &call.open.operation)
        .emit();
        s.send(serde_json::json!({"release":self.version,"space":space,"value":value,"label":self.config.label}).to_string())
            .await
    }
}

/// The host never interprets product SQL. This example explicitly imports
/// relay-lab's older, typed offline rows and verifies its object references.
async fn migrate_legacy(app: &Lab) -> anyhow::Result<()> {
    let mut tx = app.db.begin().await?;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT relation,data::text FROM public.reign_legacy_rows ORDER BY relation,ordinal",
    )
    .fetch_all(&mut *tx)
    .await?;
    for (relation, data) in rows {
        let value: serde_json::Value = serde_json::from_str(&data)?;
        let space = value["space"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("legacy namespace"))?;
        let key = match relation.as_str() {
            "records" => value["file_key"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("legacy key"))?,
            "legacy_files" => "imported",
            _ => anyhow::bail!("unexpected legacy layout"),
        };
        let mut bytes = Vec::new();
        app.files
            .get(space, key, &mut bytes)
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing legacy object"))?;
        serde_json::from_slice::<serde_json::Value>(&bytes)?;
        sqlx::query("INSERT INTO records(space,file_key) VALUES($1,$2)")
            .bind(space)
            .bind(key)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM public.reign_legacy_rows")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}
// Only signed interoperability-test packages enable this check. In particular
// verify arbitrary binary, a multipart object, an empty object and a failed
// overwrite. A partial input is never a replacement for the old object.
async fn storage_probe(files: &FileStore) -> anyhow::Result<()> {
    use anyhow::ensure;
    const SPACE: &str = "sdk_probe";
    if files.usage().await?.bytes != 0 {
        return Ok(());
    }
    let mut data = vec![0u8; (9 << 20) + 3];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut data)?;
    let binary = files.put(SPACE, "binary", &data[..]).await?;
    ensure!(binary.codec == "identity" && binary.stored_bytes == data.len() as u64);
    let empty = files.put(SPACE, "empty", tokio::io::empty()).await?;
    ensure!(empty.size == 0 && empty.codec == "identity");
    ensure!(
        files
            .get(SPACE, "empty", tokio::io::sink())
            .await?
            .is_some()
    );
    ensure!(
        files
            .get("another", "binary", tokio::io::sink())
            .await?
            .is_none()
    );
    ensure!(files.list(SPACE, None).await?.keys == ["binary", "empty"]);
    ensure!(files.list(SPACE, Some("binary")).await?.keys == ["empty"]);
    // A reader that fails partway through the upload.
    use tokio::io::{AsyncRead, ReadBuf};
    struct Interrupted(bool);
    impl AsyncRead for Interrupted {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if self.0 {
                return std::task::Poll::Ready(Err(std::io::Error::other("fixture")));
            }
            self.0 = true;
            buf.put_slice(b"partial");
            std::task::Poll::Ready(Ok(()))
        }
    }
    ensure!(
        files
            .put(SPACE, "binary", Interrupted(false))
            .await
            .is_err()
    );
    let mut copy = Vec::new();
    let info = files.get(SPACE, "binary", &mut copy).await?.unwrap();
    ensure!(copy == data && info.sha256 == binary.sha256);
    let usage = files.usage().await?;
    ensure!(usage.bytes == binary.size && usage.stored_bytes == binary.size);
    if usage.quota == Some(10 << 20) {
        // Compression cannot be used to bypass a logical quota. A failed
        // overwrite must also preserve the previous empty object.
        let text = vec![b'x'; 2 << 20];
        ensure!(files.put(SPACE, "empty", &text[..]).await.is_err());
        let unchanged = files.get(SPACE, "empty", tokio::io::sink()).await?;
        ensure!(unchanged.is_some_and(|info| info.size == 0));
        let smaller = files.put(SPACE, "binary", &text[..]).await?;
        ensure!(smaller.codec == "zstd" && smaller.stored_bytes < smaller.size);
        let current = files.usage().await?;
        ensure!(current.bytes == smaller.size && current.stored_bytes == smaller.stored_bytes);
    }
    ensure!(files.remove(SPACE, "binary").await?);
    ensure!(!files.remove(SPACE, "binary").await?);
    ensure!(files.remove(SPACE, "empty").await?);
    ensure!(files.usage().await?.bytes == 0);
    Ok(())
}
#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let b = Bootstrap::read()?;
    let legacy = b
        .resources()?
        .previous
        .is_some_and(|x| x.manifest_version < 3);
    let db = match b.resources()?.database.as_ref().map(|d| d.schema_version) {
        Some(1) => b.database(&[SCHEMA_1]).await?,
        Some(2) => b.database(&[SCHEMA_1, SCHEMA_2]).await?,
        _ => anyhow::bail!("unsupported PostgreSQL schema"),
    };
    if b.registration.release.ends_with("-fail") {
        eprintln!("Authorization: Bearer lab-fixture-do-not-store");
        anyhow::bail!("intentional readiness failure")
    }
    let app = Arc::new(Lab {
        db,
        config: b.config()?,
        audit: b.audit()?,
        files: b.files()?,
        version: b.registration.release.clone(),
    });
    b.cache()?
        .put("instance", "version", app.version.as_bytes())?;
    b.serve_with_init(app.clone(), async move {
        if legacy {
            migrate_legacy(&app).await?;
        }
        if app.config.storage_probe {
            storage_probe(&app.files).await?;
        }
        LogEvent::new(LogLevel::Info, "数据资源已就绪").emit()?;
        Ok(())
    })
    .await
}
