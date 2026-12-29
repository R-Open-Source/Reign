// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Disposable interoperability fixture. Not a production service or a Rift implementation.
use reign_service::{
    Audit, Bootstrap, CallContext, FileStore, LogEvent, LogLevel, Outcome, ServiceDb,
    route::{self, *},
    rusqlite::{OptionalExtension, Transaction, params},
};
use std::{io::Read, sync::Arc};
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
}
fn create_records(tx: &Transaction<'_>) -> anyhow::Result<()> {
    tx.execute(
        "CREATE TABLE records(space TEXT PRIMARY KEY,file_key TEXT NOT NULL) STRICT",
        [],
    )?;
    Ok(())
}
fn add_revision(tx: &Transaction<'_>) -> anyhow::Result<()> {
    tx.execute(
        "ALTER TABLE records ADD COLUMN revision INTEGER NOT NULL DEFAULT 1",
        [],
    )?;
    Ok(())
}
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
        let value = self
            .db
            .run(move |conn| {
                let tx = conn.transaction()?;
                let previous: Option<String> = tx
                    .query_row(
                        "SELECT file_key FROM records WHERE space=?",
                        [&namespace],
                        |row| row.get(0),
                    )
                    .optional()?;
                if write {
                    // Publish the object before its reference. Never overwrite a referenced object.
                    files.put(&namespace, &key, &content[..])?;
                    tx.execute(
                        "INSERT OR REPLACE INTO records(space,file_key) VALUES(?,?)",
                        params![namespace, key],
                    )?;
                    tx.commit()?;
                    if let Some(old) = previous {
                        let _ = files.remove(&namespace, &old);
                    }
                    return Ok(body);
                }
                if let Some(key) = previous {
                    let file = files
                        .open(&namespace, &key)?
                        .ok_or_else(|| anyhow::anyhow!("missing record"))?;
                    Ok(serde_json::from_reader(file.take(32769))?)
                } else {
                    Ok(serde_json::Value::Null)
                }
            })
            .await
            .map_err(|_| Code::Internal)?;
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
/// Reign 0.3's relay-lab stored a JSON file per personal space. Only this
/// service knows its old layout. All work below happens in a disposable copy.
async fn import_v1(b: &Bootstrap, db: &ServiceDb) -> anyhow::Result<()> {
    let Some(source) = b.resources()?.previous else {
        return Ok(());
    };
    if source.data_version == b.resources()?.data_version {
        return Ok(());
    }
    anyhow::ensure!(
        source.manifest_version == 1 && source.data_version == 1,
        "unsupported legacy layout"
    );
    let dir = b.data_dir.clone();
    let files = b.files()?;
    db.transaction(move |tx| {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let space = entry
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid legacy record"))?;
            anyhow::ensure!(
                space.len() == 43 && entry.metadata()?.len() <= 32768,
                "unexpected legacy file"
            );
            let contents = std::fs::read(entry.path())?;
            serde_json::from_slice::<serde_json::Value>(&contents)?;
            files.put(&space, "imported", contents.as_slice())?;
            tx.execute(
                "INSERT INTO records(space,file_key) VALUES(?,'imported')",
                [space],
            )?;
            std::fs::remove_file(entry.path())?;
        }
        Ok(())
    })
    .await
}

#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let b = Bootstrap::read()?;
    // The test suite signs both schema versions with this binary.
    let db = match b.resources()?.database.as_ref().map(|d| d.schema_version) {
        Some(1) => b.database(&[create_records]).await?,
        Some(2) => b.database(&[create_records, add_revision]).await?,
        _ => anyhow::bail!("unsupported schema"),
    };
    import_v1(&b, &db).await?;
    if b.registration.release.ends_with("-fail") {
        // Deliberately exercise host redaction and a failure after migration.
        eprintln!("Authorization: Bearer lab-fixture-do-not-store");
        anyhow::bail!("intentional readiness failure")
    }
    let app = Lab {
        db,
        config: b.config()?,
        audit: b.audit()?,
        files: b.files()?,
        version: b.registration.release.clone(),
    };
    b.cache()?
        .put("instance", "version", app.version.as_bytes())?;
    LogEvent::new(LogLevel::Info, "数据资源已就绪").emit()?;
    b.serve(Arc::new(app)).await
}
