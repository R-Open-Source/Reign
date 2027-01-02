// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::activity::{Origin, Source};
use super::{DEVICE_GRANT, GRANT, INVALID, OAuthForm};
use crate::{
    App, Shared,
    auth::{digest, equal, secret},
    config::Client,
    error::{Error, Result},
};
use axum::{
    Form, Json,
    extract::{ConnectInfo, Extension, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::PgConnection;

const ACCESS_TTL: i64 = 900;
const REFRESH_TTL: i64 = 30 * 24 * 3600;
#[derive(Deserialize)]
pub(super) struct TokenRequest {
    client_id: String,
    grant_type: String,
    redirect_uri: Option<String>,
    code: Option<String>,
    code_verifier: Option<String>,
    device_code: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

/// Replies that must commit state despite returning an OAuth error (used
/// codes, token family revocation and device polling intervals).
pub(crate) enum Reply {
    Tokens(Value),
    Error(&'static str),
}
impl Reply {
    fn response(self) -> Response {
        match self {
            Self::Tokens(v) => Json(v).into_response(),
            Self::Error(e) => Error::OAuth(e).into_response(),
        }
    }
}
pub(super) async fn exchange(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    portal: Option<Extension<crate::gateway::portal::PortalRequest>>,
    form: OAuthForm<TokenRequest>,
) -> Result<Response> {
    let Form(req) = form.map_err(|_| INVALID)?;
    let source = Source {
        ip: peer.ip().to_canonical(),
        transport: if portal.is_some() { "portal" } else { "local" },
    };
    let mut tx = app.db.pool.begin().await?;
    let client = app.oauth_client(&req.client_id)?;
    let result = match req.grant_type.as_str() {
        "authorization_code" => code(&mut tx, &app, &client, &req, source).await?,
        DEVICE_GRANT if client.device_flow => device(&mut tx, &app, &client, &req, source).await?,
        DEVICE_GRANT => return Err(Error::OAuth("unauthorized_client")),
        "refresh_token" => {
            refresh(
                &mut tx,
                &app,
                &client,
                req.refresh_token.as_deref().ok_or(INVALID)?,
                req.scope.as_deref(),
                source,
            )
            .await?
        }
        _ => return Err(Error::OAuth("unsupported_grant_type")),
    };
    tx.commit().await?;
    Ok(result.response())
}
async fn code(
    tx: &mut PgConnection,
    app: &App,
    client: &Client,
    req: &TokenRequest,
    source: Source,
) -> Result<Reply> {
    let hash = digest(req.code.as_deref().ok_or(INVALID)?);
    let redirect = req.redirect_uri.as_deref().ok_or(INVALID)?;
    let verifier = req.code_verifier.as_deref().ok_or(INVALID)?;
    if !client.permits_redirect(redirect)
        || !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return Err(GRANT);
    }
    let (user, scope, challenge, used): (String, String, String, Option<String>) = sqlx::query_as(
        "SELECT user_id,scope,challenge,grant_id FROM codes WHERE hash=$1 AND client_id=$2
         AND redirect_uri=$3 AND expires>EXTRACT(EPOCH FROM now()) FOR UPDATE",
    )
    .bind(&hash)
    .bind(&client.id)
    .bind(redirect)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(GRANT)?;
    if !equal(&digest(verifier), &challenge) {
        return Err(GRANT);
    }
    if let Some(id) = used {
        return replay(tx, &id).await;
    }
    let id = secret();
    let origin = Origin {
        source,
        method: "code",
        platform: None,
    };
    let tokens = issue(tx, app, client, &user, &scope, &id, origin).await?;
    sqlx::query("UPDATE codes SET grant_id=$1 WHERE hash=$2")
        .bind(id)
        .bind(hash)
        .execute(tx)
        .await?;
    Ok(Reply::Tokens(tokens))
}
async fn device(
    tx: &mut PgConnection,
    app: &App,
    client: &Client,
    req: &TokenRequest,
    source: Source,
) -> Result<Reply> {
    let hash = digest(req.device_code.as_deref().ok_or(INVALID)?);
    let (user, scope, denied, early): (Option<String>, String, bool, bool) = sqlx::query_as(
        "SELECT user_id,scope,denied,next_poll>EXTRACT(EPOCH FROM now()) FROM devices WHERE
         hash=$1 AND client_id=$2 AND expires>EXTRACT(EPOCH FROM now()) FOR UPDATE",
    )
    .bind(&hash)
    .bind(&client.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(Error::OAuth("expired_token"))?;
    if early || user.is_none() {
        let (increase, msg) = if early {
            (5i64, "slow_down")
        } else {
            (0, "authorization_pending")
        };
        sqlx::query(
            "UPDATE devices SET poll_interval=poll_interval+$1,
            next_poll=floor(extract(epoch FROM now()))::bigint+poll_interval+$1 WHERE hash=$2",
        )
        .bind(increase)
        .bind(hash)
        .execute(tx)
        .await?;
        return Ok(Reply::Error(msg));
    }
    sqlx::query("DELETE FROM devices WHERE hash=$1")
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    if denied {
        return Ok(Reply::Error("access_denied"));
    }
    let origin = Origin {
        source,
        method: "device",
        platform: None,
    };
    Ok(Reply::Tokens(
        issue(
            tx,
            app,
            client,
            &user.ok_or(GRANT)?,
            &scope,
            &secret(),
            origin,
        )
        .await?,
    ))
}
async fn replay(tx: &mut PgConnection, id: &str) -> Result<Reply> {
    let grant: Option<(String, String)> =
        sqlx::query_as("DELETE FROM grants WHERE id=$1 RETURNING user_id,client_id")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some((user, client)) = grant {
        crate::audit::record(tx, &user, "reign", "oauth.replay", "denied", &client).await?;
    }
    Ok(Reply::Error("invalid_grant"))
}
pub(crate) async fn refresh(
    tx: &mut PgConnection,
    app: &App,
    client: &Client,
    token: &str,
    scope: Option<&str>,
    source: Source,
) -> Result<Reply> {
    let hash = digest(token);
    let (id,current,used):(String,String,bool)=sqlx::query_as(
        "SELECT g.id,g.scope,t.used FROM refresh_tokens t JOIN grants g ON g.id=t.grant_id
         WHERE t.hash=$1 AND g.client_id=$2 AND g.expires>EXTRACT(EPOCH FROM now()) FOR UPDATE OF g,t")
        .bind(&hash).bind(&client.id).fetch_optional(&mut *tx).await?.ok_or(GRANT)?;
    if used {
        return replay(tx, &id).await;
    }
    let allowed = app.validate_scope(client, Some(&current))?;
    if let Some(request) = scope
        && app.validate_scope(client, Some(request))? != allowed
    {
        return Err(Error::OAuth("invalid_scope"));
    }
    let access = secret();
    sqlx::query("UPDATE refresh_tokens SET used=true WHERE hash=$1")
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE grants SET access_hash=$1,access_expires=least(expires,floor(extract(epoch FROM now()))::bigint+$2),
        last_ip=$4::text::inet,last_transport=$5,last_seen=extract(epoch FROM statement_timestamp())::bigint WHERE id=$3")
        .bind(digest(&access)).bind(ACCESS_TTL).bind(&id)
        .bind(source.ip.to_string()).bind(source.transport).execute(&mut *tx).await?;
    Ok(Reply::Tokens(
        tokens(tx, &id, &current, access, true).await?,
    ))
}
pub(crate) async fn issue(
    tx: &mut PgConnection,
    app: &App,
    client: &Client,
    user: &str,
    scope: &str,
    id: &str,
    origin: Origin,
) -> Result<Value> {
    app.validate_scope(client, Some(scope))?;
    let offline = scope.split(' ').any(|s| s == "offline_access");
    let lifetime = if offline { REFRESH_TTL } else { ACCESS_TTL };
    let access = secret();
    let created = sqlx::query(
        "INSERT INTO grants(id,user_id,client_id,scope,access_hash,access_expires,expires,
            origin_ip,last_ip,last_transport,login_method,platform,last_seen)
        SELECT $1,id,$3,$4,$5,floor(extract(epoch FROM now()))::bigint+$6,
        floor(extract(epoch FROM now()))::bigint+$7,$8::text::inet,$8::text::inet,$9,$10,$11,
        extract(epoch FROM now())::bigint FROM users WHERE id=$2 AND active FOR SHARE",
    )
    .bind(id)
    .bind(user)
    .bind(&client.id)
    .bind(scope)
    .bind(digest(&access))
    .bind(ACCESS_TTL)
    .bind(lifetime)
    .bind(origin.source.ip.to_string())
    .bind(origin.source.transport)
    .bind(origin.method)
    .bind(origin.platform)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if created != 1 {
        return Err(GRANT);
    }
    crate::audit::record(tx, user, "reign", "grant.issue", "success", &client.id).await?;
    tokens(tx, id, scope, access, offline).await
}
async fn tokens(
    tx: &mut PgConnection,
    id: &str,
    scope: &str,
    access: String,
    offline: bool,
) -> Result<Value> {
    let ttl: i64 = sqlx::query_scalar(
        "SELECT access_expires-floor(extract(epoch FROM now()))::bigint FROM grants WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let mut response =
        json!({"token_type":"Bearer","access_token":access,"expires_in":ttl,"scope":scope});
    if offline {
        let refresh = secret();
        sqlx::query("INSERT INTO refresh_tokens(hash,grant_id) VALUES($1,$2)")
            .bind(digest(&refresh))
            .bind(id)
            .execute(tx)
            .await?;
        response["refresh_token"] = refresh.into();
    }
    Ok(response)
}
#[derive(Deserialize)]
pub(super) struct Revocation {
    client_id: String,
    token: String,
}
pub(crate) async fn revoke_token(app: &App, client: &str, token: &str) -> Result<()> {
    app.oauth_client(client)?;
    let mut tx = app.db.pool.begin().await?;
    let actor: Option<String> = sqlx::query_scalar(
        "DELETE FROM grants WHERE client_id=$1 AND (access_hash=$2 OR id IN
         (SELECT grant_id FROM refresh_tokens WHERE hash=$2)) RETURNING user_id",
    )
    .bind(client)
    .bind(digest(token))
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(user) = actor {
        crate::audit::record(&mut tx, &user, "reign", "grant.revoke", "success", client).await?;
    }
    tx.commit().await?;
    Ok(())
}
pub(super) async fn revoke(
    State(app): State<Shared>,
    form: OAuthForm<Revocation>,
) -> Result<StatusCode> {
    let Form(form) = form.map_err(|_| INVALID)?;
    revoke_token(&app, &form.client_id, &form.token).await?;
    Ok(StatusCode::OK)
}
