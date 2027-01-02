// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::{native, portal, proxy, registration::now_ms};
use crate::{
    Shared,
    auth::{Identity, digest, secret},
    error::Error,
    modules,
};
use route::{
    Admission, Call, Code, Codec, Credentials, Host, Mode, Open, Peer, Principal, Protection,
    Result, Role, SessionInfo, Stream,
};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

pub struct ClientHost {
    app: Shared,
    identity: Arc<Mutex<Option<Identity>>>,
    portal: Mutex<Option<String>>,
    native: std::sync::atomic::AtomicBool,
    activity: crate::oauth::activity::Activity,
    close: route::CancellationToken,
}
impl ClientHost {
    pub fn new(app: Shared) -> Self {
        Self {
            app,
            identity: Arc::default(),
            portal: Mutex::default(),
            native: Default::default(),
            activity: Default::default(),
            close: route::CancellationToken::new(),
        }
    }
    pub async fn watch(&self) {
        if self.native.load(std::sync::atomic::Ordering::Acquire) {
            tokio::time::sleep(Duration::from_secs(native::TTL)).await;
            return;
        }
        let grant = self
            .identity
            .lock()
            .unwrap()
            .as_ref()
            .map(|u| u.grant.clone());
        let device = self.portal.lock().unwrap().clone();
        loop {
            tokio::select! {
                _=self.close.cancelled()=>return,
                _=tokio::time::sleep(Duration::from_secs(1))=>{}
            }
            let active = match (&grant, &device) {
                (Some(grant), None) => self.app.grant_exists(grant.clone()).await,
                (None, Some(hash)) => portal::privilege(&self.app.db, hash.clone())
                    .await
                    .is_some(),
                _ => false,
            };
            if !active {
                return;
            }
        }
    }
}

fn identity(session: &SessionInfo) -> Result<&Identity> {
    session
        .principal
        .as_ref()
        .and_then(|p| p.claims.as_ref())
        .and_then(|c| c.downcast_ref())
        .ok_or(Code::Unauthenticated)
}
fn json_call(o: &Open) -> bool {
    o.mode == Mode::Unary && o.codec == Codec::Json && o.protection == Protection::Transport
}

#[route::async_trait]
impl Host for ClientHost {
    async fn authenticate(
        &self,
        peer: &Peer,
        role: Role,
        credentials: &Credentials,
        previous: Option<&Principal>,
    ) -> Result<Principal> {
        if role != Role::Client || credentials.proof.len() != 43 {
            return Err(Code::Unauthenticated);
        }
        let raw = std::str::from_utf8(&credentials.proof).map_err(|_| Code::Unauthenticated)?;
        if credentials.scheme == native::SCHEME && previous.is_none() {
            let login = native::authenticate(&self.app, peer)?;
            self.native
                .store(true, std::sync::atomic::Ordering::Release);
            return Ok(login);
        }
        if credentials.scheme == reign_portal::SCHEME && previous.is_none() {
            let hash = digest(raw);
            let principal = portal::authenticate(&self.app, hash.clone()).await?;
            *self.portal.lock().unwrap() = Some(hash);
            return Ok(principal);
        }
        if credentials.scheme != "reign-access" {
            return Err(Code::Unauthenticated);
        }
        let user = self
            .app
            .identity(digest(raw))
            .await
            .map_err(|_| Code::Unauthenticated)?;
        let binding = digest(&format!(
            "{}\0{}\0{}\0{}",
            user.issuer, user.sub, user.client_id, user.grant
        ));
        let session = match previous {
            Some(p) => {
                let old = p
                    .claims
                    .as_ref()
                    .and_then(|a| a.downcast_ref::<Identity>())
                    .ok_or(Code::Forbidden)?;
                if p.binding != binding || user.scope.split(' ').any(|s| !old.granted(s)) {
                    return Err(Code::Forbidden);
                }
                p.session_id.clone()
            }
            None => secret(),
        };
        let ttl = (user.expires as u64 * 1000)
            .saturating_sub(now_ms())
            .min(900000) as u32;
        if ttl == 0 {
            return Err(Code::Unauthenticated);
        }
        self.activity.observe(&self.app.db, &user, peer).await;
        *self.identity.lock().unwrap() = Some(user.clone());
        let mut principal = Principal::new(binding, session, ttl);
        principal.claims = Some(Arc::new(user));
        Ok(principal)
    }

    async fn authorize(&self, s: &SessionInfo, o: &Open) -> Result<Admission> {
        if s.role != Role::Client || o.context.is_some() {
            return Err(Code::Forbidden);
        }
        if native::access(s).is_some() {
            return native::authorize(o);
        }
        if let Some(access) = portal::access(s) {
            return portal::admit(&self.app, access, o).await;
        }
        let user = self
            .app
            .identity(identity(s)?.hash.clone())
            .await
            .map_err(|_| Code::Revoked)?;
        let mut a = Admission::new(secret(), o.budget_ms.min(10000));
        a.limits.message_max = 65536;
        if o.service_id == "core" {
            if o.api_major != 1 {
                return Err(Code::Version);
            }
            if !json_call(o) || o.space_hint.is_some() || o.idempotency_key.is_some() {
                return Err(Code::InvalidArgument);
            }
            match o.operation.as_str() {
                "identity.get" if !user.granted("profile") => return Err(Code::Forbidden),
                "identity.get" | "services.list" | "spaces.list" | "session.close" => {}
                _ => return Err(Code::NotFound),
            }
        } else if let Some(plugin) = self.app.registry().get(&o.service_id).cloned() {
            if !json_call(o)
                || o.api_major != 1
                || o.space_hint
                    .as_ref()
                    .is_some_and(|h| *h != user.space(&o.service_id))
            {
                return Err(Code::Forbidden);
            }
            let op = plugin
                .manifest
                .routes
                .iter()
                .find(|r| r.operation() == o.operation)
                .ok_or(Code::NotFound)?;
            if !user.granted(&op.scope(&o.service_id)) {
                return Err(Code::Forbidden);
            }
            if o.idempotency_key.is_some() {
                return Err(Code::InvalidArgument);
            }
        } else {
            a = proxy::admit(&self.app, s, o, user, self.identity.clone()).await?;
        }
        self.activity
            .observe(&self.app.db, identity(s)?, &s.peer)
            .await;
        Ok(a)
    }

    async fn dispatch(&self, call: Call, stream: &mut Stream) -> Result<()> {
        if let Some(login) = native::access(&call.session) {
            return native::dispatch(&self.app, login, &call.open.operation, stream).await;
        }
        if let Some(access) = portal::access(&call.session) {
            return portal::dispatch(&self.app, access, &call, stream).await;
        }
        if call.admission.context.is_some() {
            return proxy::forward(call, stream).await;
        }
        let payload = stream.recv().await?.ok_or(Code::InvalidArgument)?;
        if stream.recv().await?.is_some() {
            return Err(Code::InvalidArgument);
        }
        let user = self
            .app
            .identity(identity(&call.session)?.hash.clone())
            .await
            .map_err(|_| Code::Revoked)?;
        let body: Value = serde_json::from_slice(&payload).map_err(|_| Code::InvalidArgument)?;
        let op = call.open.operation.as_str();
        let answer = if call.open.service_id == "core" {
            if !body.is_object() {
                return Err(Code::InvalidArgument);
            }
            match op {
                "identity.get" => json!(user),
                "services.list" => json!({"services":available(&self.app,&user)}),
                "spaces.list" => {
                    let id = body["service_id"].as_str().ok_or(Code::InvalidArgument)?;
                    if !available(&self.app, &user)
                        .iter()
                        .any(|s| s["service_id"] == id)
                    {
                        return Err(Code::NotFound);
                    }
                    json!({"spaces":[{"space_id":user.space(id),"name":"个人空间"}]})
                }
                "session.close" => {
                    let close = self.close.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        close.cancel();
                    });
                    json!({"closed":true})
                }
                _ => return Err(Code::NotFound),
            }
        } else {
            let data = modules::invoke(&self.app, user, call.open.service_id.clone(), op, body)
                .await
                .map_err(|e| match e {
                    Error::Api(status, _) => match status.as_u16() {
                        409 => Code::Conflict,
                        404 => Code::NotFound,
                        401 => Code::Revoked,
                        403 => Code::Forbidden,
                        413 => Code::TooLarge,
                        503 => Code::Busy,
                        _ => Code::Internal,
                    },
                    _ => Code::Internal,
                })?;
            if data.status >= 400 {
                return Err(match data.status {
                    403 => Code::Forbidden,
                    404 => Code::NotFound,
                    409 => Code::Conflict,
                    400..=499 => Code::InvalidArgument,
                    _ => Code::Internal,
                });
            }
            data.body
        };
        stream.send(answer.to_string()).await
    }
}
fn available(app: &Shared, user: &Identity) -> Vec<Value> {
    let mut list = Vec::new();
    for (id, plugin) in app.registry().iter() {
        let ops: Vec<_> = plugin
            .manifest
            .routes
            .iter()
            .filter(|r| user.granted(&r.scope(id)))
            .map(|r| r.operation())
            .collect();
        if !ops.is_empty() {
            list.push(json!({"service_id":id,"api_major":1,"operations":ops,"status":"ready","generation":1}));
        }
    }
    list.extend(app.managed.available(user));
    list
}
