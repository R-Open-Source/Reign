// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Disposable interoperability fixture. Not a production service or a Rift implementation.
use reign_service::{
    Bootstrap, CallContext,
    route::{self, *},
};
use std::{path::PathBuf, sync::Arc};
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
struct Lab {
    data: PathBuf,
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
        let space = CallContext::from_open(&call.open)?.space_id;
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
        let path = self.data.join(space);
        if call.open.operation == "record.put" {
            if call.cancelled.is_cancelled() {
                return Err(Code::Cancelled);
            }
            std::fs::write(&path, body.to_string()).map_err(|_| Code::Internal)?;
        }
        let value = std::fs::read(&path)
            .ok()
            .and_then(|d| serde_json::from_slice::<serde_json::Value>(&d).ok());
        s.send(serde_json::json!({"release":self.version,"space":space,"value":value}).to_string())
            .await
    }
}
#[tokio::main(worker_threads = 2)]
async fn main() -> anyhow::Result<()> {
    let b = Bootstrap::read()?;
    if b.registration.release.ends_with("-fail") {
        anyhow::bail!("intentional readiness failure")
    }
    let app = Lab {
        data: b.data_dir.clone(),
        version: b.registration.release.clone(),
    };
    b.serve(Arc::new(app)).await
}
