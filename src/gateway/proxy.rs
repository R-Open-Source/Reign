// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Route-to-Route reverse proxy. Reserve the actual downstream stream before
//! ACCEPT so that rejection and backpressure propagate to the original caller.
use super::registration::{context, now_ms};
use crate::{
    Shared,
    auth::{Identity, secret},
    manager::Running,
};
use route::{
    Admission, Call, CallLimits, CiphertextHandler, Code, Lease, LeaseKind, Mode, Open, Protection,
    Result, SessionInfo, Stream, Value,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::{Instant, timeout_at};

struct Bridge {
    app: Shared,
    running: Running,
    incoming: Mutex<Option<Stream>>,
    credentials: Arc<Mutex<Option<Identity>>>,
    scope: String,
    actor: String,
    upload: u32,
    download: u32,
}
struct Opaque;
#[route::async_trait]
impl CiphertextHandler for Opaque {
    async fn dispatch_ciphertext(&self, call: Call, s: &mut Stream) -> Result<()> {
        if call.open.protection != Protection::EndToEnd {
            return Err(Code::Forbidden);
        }
        forward(call, s).await
    }
}
fn until(user: &Identity) -> u64 {
    (now_ms() + 12_000).min(user.expires as u64 * 1000)
}

pub async fn admit(
    app: &Shared,
    session: &SessionInfo,
    o: &Open,
    user: Identity,
    credentials: Arc<Mutex<Option<Identity>>>,
) -> Result<Admission> {
    let start = Instant::now();
    let running = app.managed.acquire(&o.service_id)?;
    let service = &running.record.active;
    if !service.clients.iter().any(|c| c.id == user.client_id) {
        return Err(Code::Forbidden);
    }
    if o.api_major != service.manifest.api_major {
        return Err(Code::Version);
    }
    let op = service
        .manifest
        .operations
        .iter()
        .find(|p| p.name == o.operation)
        .ok_or(Code::NotFound)?;
    if !user.granted(&op.scope) {
        return Err(Code::Forbidden);
    }
    if op.mode != o.mode.as_str()
        || op.codec != o.codec.as_str()
        || op.protection != o.protection.as_str()
    {
        return Err(Code::Forbidden);
    }
    if (op.retry == "keyed") != o.idempotency_key.is_some() {
        return Err(Code::InvalidArgument);
    }
    let space = user.space(&o.service_id);
    if o.space_hint.as_ref().is_some_and(|hint| *hint != space) {
        return Err(Code::Forbidden);
    }
    let mut a = Admission::new(secret(), o.budget_ms.min(op.deadline_ms));
    let mut ctx = context(&a.request_id, until(&user));
    for (key, value) in [
        ("issuer", &user.issuer),
        ("sub", &user.sub),
        ("client_id", &user.client_id),
        ("app_id", &service.manifest.app_id),
        ("service_id", &o.service_id),
        ("operation", &o.operation),
        ("space_id", &space),
        ("grant_id", &user.grant),
        ("session_id", &session.session_id),
    ] {
        ctx.insert(key.into(), value.clone().into());
    }
    ctx.insert("api_major".into(), u64::from(o.api_major).into());
    ctx.insert("connection_epoch".into(), running.live.epoch.into());
    ctx.insert("generation".into(), running.record.generation.into());
    ctx.insert("scopes".into(), Value::Array(vec![op.scope.clone().into()]));
    // SessionInfo is supplied by Route on the authenticated public connection.
    // A caller cannot set context, and the internal service socket is unrelated.
    if op.udp_source && session.peer.transport == route::Transport::Quic {
        ctx.insert("udp_source".into(), session.peer.address.to_string().into());
    }
    let mut outbound = o.clone();
    outbound.context = Some(ctx);
    outbound.space_hint = None;
    let deadline = start + Duration::from_millis(a.budget_ms.into());
    let (upload, download) = if o.mode == Mode::Unary {
        a.limits.message_max = op.request_max.max(op.response_max);
        (op.request_max, op.response_max)
    } else {
        a.limits = CallLimits {
            message_max: op.message_max,
            idle: Duration::from_millis(op.idle_ms.into()),
            lifetime: Duration::from_millis(op.lifetime_ms.into()),
            bytes_per_second: Some(op.bytes_per_second),
        };
        (op.message_max, op.message_max)
    };
    let conn = &running.live.connection;
    outbound.budget_ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u32;
    if outbound.budget_ms == 0 {
        return Err(Code::Deadline);
    }
    let reverse = if o.protection == Protection::EndToEnd {
        a.ciphertext = Some(Arc::new(Opaque));
        timeout_at(deadline, conn.open_ciphertext(outbound, a.limits)).await
    } else {
        timeout_at(deadline, conn.open_with(outbound, a.limits)).await
    }
    .map_err(|_| Code::Deadline)??;
    if reverse.request_id().as_deref() != Some(&a.request_id) {
        return Err(Code::Protocol);
    }
    if !app.grant_exists(user.grant.clone()).await {
        return Err(Code::Revoked);
    }
    a.budget_ms = deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u32;
    if a.budget_ms == 0 {
        return Err(Code::Deadline);
    }
    let scope = op.scope.clone();
    a.context = Some(Arc::new(Bridge {
        app: app.clone(),
        running,
        incoming: Mutex::new(Some(reverse)),
        credentials,
        scope,
        actor: user.sub.clone(),
        upload,
        download,
    }));
    Ok(a)
}

async fn pipe(rx: &mut route::Receiver, tx: &mut route::Sender, max: u32) -> Result<()> {
    let mut total = 0usize;
    while let Some(fragment) = rx.recv_fragment().await? {
        total += fragment.bytes.len();
        if total > max as usize {
            return Err(Code::TooLarge);
        }
        tx.send_fragment(fragment.bytes, fragment.eom).await?;
        if fragment.eom {
            total = 0;
        }
    }
    tx.finish()
}

pub async fn forward(call: Call, stream: &mut Stream) -> Result<()> {
    let b = call
        .admission
        .context
        .as_ref()
        .and_then(|c| c.downcast_ref::<Bridge>())
        .ok_or(Code::Internal)?;
    let request = call.admission.request_id.clone();
    let op = call.open.operation.clone();
    b.running
        .live
        .requests
        .lock()
        .unwrap()
        .insert(request.clone(), (b.actor.clone(), op.clone()));
    let mut trace = Trace {
        bridge: b,
        request,
        op,
        started: Instant::now(),
        result: Err(Code::Cancelled),
    };
    trace.result = transfer_call(&call, b, stream).await;
    trace.result
}

struct Trace<'a> {
    bridge: &'a Bridge,
    request: String,
    op: String,
    started: Instant,
    result: Result<()>,
}
impl Drop for Trace<'_> {
    fn drop(&mut self) {
        let b = self.bridge;
        b.running
            .live
            .requests
            .lock()
            .unwrap()
            .remove(&self.request);
        let (level, msg) = if self.result.is_ok() {
            (reign_package::Level::Info, "调用完成")
        } else {
            (reign_package::Level::Warn, "调用中断")
        };
        let mut line = b.running.live.origin.line("route", level, msg);
        line.operation = self.op.clone();
        line.request = self.request.clone();
        line.actor = b.actor.clone();
        line.elapsed = Some(self.started.elapsed().as_millis() as i64);
        if let Err(code) = self.result {
            line.error = code.as_str().into();
        }
        b.app.logs.send(line);
    }
}
async fn transfer_call(call: &Call, b: &Bridge, stream: &mut Stream) -> Result<()> {
    let mut reverse = b.incoming.lock().unwrap().take().ok_or(Code::Internal)?;
    let (request, response) = stream.parts();
    let (outbound, inbound) = reverse.parts();
    let transfer = async {
        tokio::try_join!(
            pipe(response, outbound, b.upload),
            pipe(inbound, request, b.download)
        )?;
        Ok(())
    };
    tokio::pin!(transfer);
    let mut epoch = 1u64;
    let mut tick = tokio::time::interval_at(
        Instant::now() + Duration::from_secs(3),
        Duration::from_secs(3),
    );
    loop {
        tokio::select! {
            result=&mut transfer=>return result,
            _=call.cancelled.cancelled()=>return Err(Code::Cancelled),
            _=tick.tick()=>{
                epoch+=1;
                // REAUTH may replace the access hash while this call is open.
                // The host only accepts the same user, client and grant.
                let current = b.credentials.lock().unwrap().clone().ok_or(Code::Revoked)?;
                let valid = current.granted(&b.scope)
                    && b.app.identity(current.hash.clone()).await.is_ok();
                let expiry=until(&current);
                let ttl=if valid{expiry.saturating_sub(now_ms()).min(12000) as u32}else{0};
                b.running.live.connection.send_lease(Lease{kind:LeaseKind::Grant,
                    reference:call.admission.request_id.clone(),epoch,ttl_ms:ttl,until_ms:Some(expiry)})?;
                if ttl==0{return Err(Code::Revoked);}
            }
        }
    }
}
