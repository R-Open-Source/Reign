use super::{DEVICE_GRANT, GRANT, INVALID, OAuthForm};
use crate::{
    App, Shared,
    auth::{digest, equal, secret},
    config::Client,
    error::{Error, Result},
};
use axum::{
    Form, Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::json;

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

pub(super) async fn exchange(
    State(app): State<Shared>,
    form: OAuthForm<TokenRequest>,
) -> Result<Response> {
    let Form(req) = form.map_err(|_| INVALID)?;
    let service = app.clone();
    app.db
        .write(move |tx| {
            let client = service.oauth_client(&req.client_id)?;
            match req.grant_type.as_str() {
                "authorization_code" => code(tx, &service, &client, &req),
                DEVICE_GRANT if client.device_flow => device(tx, &service, &client, &req),
                DEVICE_GRANT => Err(Error::OAuth("unauthorized_client")),
                "refresh_token" => refresh(tx, &service, &client, &req),
                _ => Err(Error::OAuth("unsupported_grant_type")),
            }
        })
        .await
}

fn code(tx: &Transaction, app: &App, client: &Client, req: &TokenRequest) -> Result<Response> {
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
    let (user, scope, challenge, used): (String, String, String, Option<String>) = tx
        .query_row(
            "SELECT user_id,scope,challenge,grant_id FROM codes WHERE hash=?1 AND
             client_id=?2 AND redirect_uri=?3 AND expires>unixepoch()",
            params![hash, client.id, redirect],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
        .ok_or(GRANT)?;
    if !equal(&digest(verifier), &challenge) {
        return Err(GRANT);
    }
    if let Some(id) = used {
        return replay(tx, &id);
    }
    let grant = secret();
    let response = issue(tx, app, client, &user, &scope, &grant)?;
    tx.execute(
        "UPDATE codes SET grant_id=?1 WHERE hash=?2",
        params![grant, hash],
    )?;
    Ok(response)
}

fn device(tx: &Transaction, app: &App, client: &Client, req: &TokenRequest) -> Result<Response> {
    let hash = digest(req.device_code.as_deref().ok_or(INVALID)?);
    let (user, scope, denied, early): (Option<String>, String, bool, bool) = tx
        .query_row(
            "SELECT user_id,scope,denied,next_poll>unixepoch() FROM devices WHERE
             hash=?1 AND client_id=?2 AND expires>unixepoch()",
            params![hash, client.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
        .ok_or(Error::OAuth("expired_token"))?;
    if early || user.is_none() {
        let (increase, msg) = if early {
            (5, "slow_down")
        } else {
            (0, "authorization_pending")
        };
        tx.execute(
            "UPDATE devices SET interval=interval+?1,next_poll=unixepoch()+interval+?1
             WHERE hash=?2",
            params![increase, hash],
        )?;
        // Commit interval changes even when the protocol response is HTTP 400.
        return Ok(Error::OAuth(msg).into_response());
    }
    tx.execute("DELETE FROM devices WHERE hash=?1", [hash])?;
    if denied {
        return Ok(Error::OAuth("access_denied").into_response());
    }
    issue(tx, app, client, &user.ok_or(GRANT)?, &scope, &secret())
}

fn replay(tx: &Transaction, id: &str) -> Result<Response> {
    let grant = tx
        .query_row(
            "DELETE FROM grants WHERE id=?1 RETURNING user_id,client_id",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    if let Some((user, client)) = grant {
        crate::audit::record(tx, &user, "reign", "oauth.replay", "denied", &client)?;
    }
    // Returning Err here would roll back the revocation.
    Ok(GRANT.into_response())
}

fn refresh(tx: &Transaction, app: &App, client: &Client, req: &TokenRequest) -> Result<Response> {
    let hash = digest(req.refresh_token.as_deref().ok_or(INVALID)?);
    let (id, scope, used): (String, String, bool) = tx
        .query_row(
            "SELECT g.id,g.scope,t.used FROM refresh_tokens t JOIN grants g ON
             g.id=t.grant_id WHERE t.hash=?1 AND g.client_id=?2 AND
             g.expires>unixepoch()",
            params![hash, client.id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .ok_or(GRANT)?;
    if used {
        return replay(tx, &id);
    }
    let current = app.validate_scope(client, Some(&scope))?;
    if let Some(request) = req.scope.as_deref()
        && app.validate_scope(client, Some(request))? != current
    {
        return Err(Error::OAuth("invalid_scope"));
    }
    let access = secret();
    tx.execute("UPDATE refresh_tokens SET used=1 WHERE hash=?1", [hash])?;
    tx.execute(
        "UPDATE grants SET
             access_hash=?1,access_expires=MIN(expires,unixepoch()+?2) WHERE id=?3",
        params![digest(&access), ACCESS_TTL, id],
    )?;
    tokens(tx, &id, &scope, access, true)
}

fn issue(
    tx: &Transaction,
    app: &App,
    client: &Client,
    user: &str,
    scope: &str,
    id: &str,
) -> Result<Response> {
    app.validate_scope(client, Some(scope))?;
    let offline = scope.split(' ').any(|s| s == "offline_access");
    let lifetime = if offline { REFRESH_TTL } else { ACCESS_TTL };
    let access = secret();
    let created = tx.execute(
        "INSERT INTO
             grants(id,user_id,client_id,scope,access_hash,access_expires,expires)
             SELECT ?1,id,?3,?4,?5,unixepoch()+?6,unixepoch()+?7 FROM users WHERE
             id=?2 AND active",
        params![
            id,
            user,
            client.id,
            scope,
            digest(&access),
            ACCESS_TTL,
            lifetime
        ],
    )?;
    if created != 1 {
        return Err(GRANT);
    }
    crate::audit::record(tx, user, "reign", "grant.issue", "success", &client.id)?;
    tokens(tx, id, scope, access, offline)
}

fn tokens(
    tx: &Transaction,
    id: &str,
    scope: &str,
    access: String,
    offline: bool,
) -> Result<Response> {
    let ttl: i64 = tx.query_row(
        "SELECT access_expires-unixepoch() FROM grants WHERE id=?1",
        [id],
        |r| r.get(0),
    )?;
    let mut response =
        json!({"token_type":"Bearer","access_token":access,"expires_in":ttl,"scope":scope});
    if offline {
        let refresh = secret();
        tx.execute(
            "INSERT INTO refresh_tokens(hash,grant_id) VALUES(?1,?2)",
            params![digest(&refresh), id],
        )?;
        response["refresh_token"] = refresh.into();
    }
    Ok(Json(response).into_response())
}

#[derive(Deserialize)]
pub(super) struct Revocation {
    client_id: String,
    token: String,
}

pub(super) async fn revoke(
    State(app): State<Shared>,
    form: OAuthForm<Revocation>,
) -> Result<StatusCode> {
    let Form(form) = form.map_err(|_| INVALID)?;
    app.oauth_client(&form.client_id)?;
    app.db
        .write(move |tx| {
            let actor: Option<String> = tx
                .query_row(
                    "DELETE FROM grants WHERE client_id=?1 AND (access_hash=?2 OR id IN
             (SELECT grant_id FROM refresh_tokens WHERE hash=?2)) RETURNING user_id",
                    params![form.client_id, digest(&form.token)],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(user) = actor {
                crate::audit::record(
                    tx,
                    &user,
                    "reign",
                    "grant.revoke",
                    "success",
                    &form.client_id,
                )?;
            }
            Ok(StatusCode::OK)
        })
        .await
}
