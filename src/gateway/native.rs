// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! First-party native login over a pinned Route channel. A login connection
//! cannot open user, service, portal or admin operations. No HTTP fallback.
use crate::{
    Shared,
    auth::{digest, equal, secret},
    config::Client,
    error::Error,
    oauth::{
        activity::{Origin, Source, platform},
        token,
    },
};
use route::{Admission, Code, Open, Principal, SessionInfo, Stream};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, OwnedSemaphorePermit};

pub const SCHEME: &str = "reign-login";
pub const TTL: u64 = 180;
pub struct Login {
    source: Source,
    _permit: OwnedSemaphorePermit,
    state: Mutex<Step>,
}
struct Pending {
    client: Client,
    scope: String,
    challenge: String,
    ticket: String,
    until: Instant,
}
enum Step {
    Start,
    Consent(Pending),
    Code {
        request: Pending,
        user: String,
        credential: String,
    },
    Closed,
}

pub fn authenticate(app: &Shared, peer: &route::Peer) -> route::Result<Principal> {
    let source = Source::route(peer);
    let ip = source.ip;
    if !app.limits.allow(format!("direct-open:{ip}"), 240, 60) {
        return Err(Code::Busy);
    }
    let permit = app
        .native_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Code::Busy)?;
    let mut p = Principal::new(secret(), secret(), (TTL * 1000) as u32);
    p.claims = Some(Arc::new(Login {
        source,
        _permit: permit,
        state: Mutex::new(Step::Start),
    }));
    Ok(p)
}
pub fn access(s: &SessionInfo) -> Option<&Login> {
    s.principal.as_ref()?.claims.as_ref()?.downcast_ref()
}
pub fn authorize(o: &Open) -> route::Result<Admission> {
    if o.service_id != "core"
        || o.api_major != 1
        || o.mode != route::Mode::Unary
        || o.codec != route::Codec::Json
        || o.protection != route::Protection::Transport
        || o.context.is_some()
        || o.space_hint.is_some()
        || o.idempotency_key.is_some()
        || !matches!(
            o.operation.as_str(),
            "login.begin"
                | "login.approve"
                | "login.exchange"
                | "login.cancel"
                | "login.refresh"
                | "login.revoke"
        )
    {
        return Err(Code::Forbidden);
    }
    let mut a = Admission::new(secret(), o.budget_ms.min(15000));
    a.limits.message_max = 8192;
    Ok(a)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    client_id: String,
    scope: String,
    challenge: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approve {
    ticket: String,
    username: String,
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    code: String,
    verifier: String,
    platform: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Renew {
    client_id: String,
    token: String,
}
fn parse<T: DeserializeOwned>(bytes: &[u8]) -> route::Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Code::InvalidArgument)
}
fn mapped(error: Error) -> Code {
    match error {
        Error::OAuth("invalid_grant") => Code::Unauthenticated,
        Error::Page(axum::http::StatusCode::TOO_MANY_REQUESTS, _) => Code::Busy,
        Error::Internal(_) => Code::Unavailable,
        _ => Code::Forbidden,
    }
}
fn db(_: sqlx::Error) -> Code {
    Code::Unavailable
}
fn client(app: &Shared, id: &str) -> route::Result<Client> {
    app.client(id)
        .filter(|c| c.native_login)
        .ok_or(Code::Forbidden)
}
fn still_allowed(app: &Shared, r: &Pending) -> route::Result<()> {
    if Instant::now() >= r.until || client(app, &r.client.id)? != r.client {
        return Err(Code::Forbidden);
    }
    app.validate_scope(&r.client, Some(&r.scope))
        .map_err(mapped)?;
    Ok(())
}
impl Login {
    async fn handle(&self, app: &Shared, op: &str, data: &[u8]) -> route::Result<Value> {
        // A proof or verifier may only be attempted once, including failures.
        let mut state = self.state.try_lock().map_err(|_| Code::Busy)?;
        let old = std::mem::replace(&mut *state, Step::Closed);
        match (op, old) {
            ("login.begin", Step::Start) => {
                let r: Begin = parse(data)?;
                if !crate::manager::store::safe_data_id(&r.challenge) {
                    return Err(Code::InvalidArgument);
                }
                let client = client(app, &r.client_id)?;
                let scope = app
                    .validate_scope(&client, Some(&r.scope))
                    .map_err(mapped)?;
                let ticket = secret();
                let names: Vec<_> = scope
                    .split(' ')
                    .map(|id| {
                        let label = match id {
                            "profile" => "读取账号基本资料".to_owned(),
                            "offline_access" => "保持登录，最长 30 天".to_owned(),
                            _ => app.managed.permission(id).unwrap_or_else(|| id.to_owned()),
                        };
                        json!({"id":id,"label":label})
                    })
                    .collect();
                let reply = json!({"issuer":app.cfg.issuer,"client_id":client.id,"name":client.name,"permissions":names,"ticket":ticket,"expires_in":120,"accepts_platform":true});
                *state = Step::Consent(Pending {
                    client,
                    scope,
                    challenge: r.challenge,
                    ticket: digest(&ticket),
                    until: Instant::now() + Duration::from_secs(120),
                });
                Ok(reply)
            }
            ("login.cancel", Step::Consent(_)) => Ok(json!({"ok":true})),
            ("login.approve", Step::Consent(mut r)) => {
                let req: Approve = parse(data)?;
                still_allowed(app, &r)?;
                if !equal(&r.ticket, &digest(&req.ticket)) {
                    return Err(Code::Forbidden);
                }
                let (user, credential, _) = app
                    .authenticate_password(self.source.ip, &req.username, req.password)
                    .await
                    .map_err(mapped)?
                    .ok_or(Code::Unauthenticated)?;
                let code = secret();
                r.ticket = digest(&code);
                r.until = Instant::now() + Duration::from_secs(30);
                *state = Step::Code {
                    request: r,
                    user,
                    credential,
                };
                Ok(json!({"code":code}))
            }
            (
                "login.exchange",
                Step::Code {
                    request: r,
                    user,
                    credential,
                },
            ) => {
                let req: Exchange = parse(data)?;
                still_allowed(app, &r)?;
                if !equal(&r.ticket, &digest(&req.code))
                    || !equal(&r.challenge, &digest(&req.verifier))
                {
                    return Err(Code::Forbidden);
                }
                let mut tx = app.db.pool.begin().await.map_err(db)?;
                let name:String=sqlx::query_scalar("SELECT username FROM users WHERE id=$1 AND password_hash=$2 AND active FOR SHARE")
                    .bind(&user).bind(credential).fetch_optional(&mut *tx).await.map_err(db)?.ok_or(Code::Revoked)?;
                still_allowed(app, &r)?;
                let origin = Origin {
                    source: self.source,
                    method: "native",
                    platform: platform(req.platform.as_deref()),
                };
                let tokens =
                    token::issue(&mut tx, app, &r.client, &user, &r.scope, &secret(), origin)
                        .await
                        .map_err(mapped)?;
                crate::audit::record(
                    &mut tx,
                    &name,
                    "reign",
                    "account.native",
                    "success",
                    &r.client.id,
                )
                .await
                .map_err(db)?;
                tx.commit().await.map_err(db)?;
                Ok(tokens)
            }
            ("login.refresh" | "login.revoke", Step::Start) => {
                let r: Renew = parse(data)?;
                let client = client(app, &r.client_id)?;
                if !crate::manager::store::safe_data_id(&r.token) {
                    return Err(Code::Unauthenticated);
                }
                if op == "login.revoke" {
                    token::revoke_token(app, &client.id, &r.token)
                        .await
                        .map_err(mapped)?;
                    Ok(json!({"ok":true}))
                } else {
                    let mut tx = app.db.pool.begin().await.map_err(db)?;
                    let reply = token::refresh(&mut tx, app, &client, &r.token, None, self.source)
                        .await
                        .map_err(mapped)?;
                    tx.commit().await.map_err(db)?;
                    match reply {
                        token::Reply::Tokens(body) => Ok(body),
                        token::Reply::Error(_) => Err(Code::Unauthenticated),
                    }
                }
            }
            _ => Err(Code::Forbidden),
        }
    }
}
pub async fn dispatch(app: &Shared, login: &Login, op: &str, s: &mut Stream) -> route::Result<()> {
    let data = s.recv().await?.ok_or(Code::InvalidArgument)?;
    if s.recv().await?.is_some() || data.len() > 8192 {
        return Err(Code::InvalidArgument);
    }
    let reply = login.handle(app, op, &data).await?;
    s.send(serde_json::to_vec(&reply).map_err(|_| Code::Internal)?)
        .await
}
