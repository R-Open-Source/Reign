use super::{INVALID, OAuthForm};
use crate::{
    Shared,
    auth::{digest, secret},
    error::{Error, Result},
    web,
};
use anyhow::Context;
use axum::{
    Form,
    extract::{Query, State, rejection::QueryRejection},
    http::{HeaderMap, Uri},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Deserialize, Serialize)]
pub(super) struct Authorization {
    response_type: String,
    client_id: String,
    redirect_uri: String,
    scope: Option<String>,
    state: String,
    code_challenge: String,
    code_challenge_method: String,
}

impl Authorization {
    fn callback(&self, name: &str, value: &str) -> Result<Response> {
        let mut url = Url::parse(&self.redirect_uri).map_err(|_| INVALID)?;
        url.query_pairs_mut()
            .append_pair(name, value)
            .append_pair("state", &self.state);
        Ok(Redirect::to(url.as_str()).into_response())
    }
}

pub(super) async fn start(
    State(app): State<Shared>,
    headers: HeaderMap,
    uri: Uri,
    query: std::result::Result<Query<Authorization>, QueryRejection>,
) -> Result<Response> {
    let Query(mut req) = query.map_err(|_| INVALID)?;
    let client = app.oauth_client(&req.client_id)?;
    if !client.permits_redirect(&req.redirect_uri) || req.state.is_empty() || req.state.len() > 512
    {
        return Err(INVALID);
    }
    if req.response_type != "code" {
        return req.callback("error", "unsupported_response_type");
    }
    if req.code_challenge_method != "S256"
        || !URL_SAFE_NO_PAD
            .decode(&req.code_challenge)
            .is_ok_and(|v| v.len() == 32)
    {
        return req.callback("error", "invalid_request");
    }
    let Ok(scope) = app.validate_scope(&client, req.scope.as_deref()) else {
        return req.callback("error", "invalid_scope");
    };
    let Some(session) = app.session(&headers).await? else {
        return Ok(web::login_form(&app, &headers, &uri.to_string(), None));
    };
    req.scope = Some(scope.clone());
    let ticket = secret();
    let hash = digest(&ticket);
    let sid = session.hash.clone();
    let saved = serde_json::to_string(&req).context("保存授权申请失败")?;
    app.db
        .write(move |tx| {
            tx.execute(
                "INSERT INTO pending(hash,session_hash,request,expires)
             VALUES(?1,?2,?3,unixepoch()+600)",
                params![hash, sid, saved],
            )?;
            Ok(())
        })
        .await?;
    Ok(web::consent(&app, &session, &client, &scope, &ticket, None).into_response())
}

#[derive(Deserialize)]
pub(super) struct Decision {
    pub csrf: String,
    pub ticket: String,
    pub decision: String,
}

impl Decision {
    pub fn approved(&self) -> Result<bool> {
        match self.decision.as_str() {
            "allow" => Ok(true),
            "deny" => Ok(false),
            _ => Err(INVALID),
        }
    }
}

pub(super) async fn decide(
    State(app): State<Shared>,
    headers: HeaderMap,
    form: OAuthForm<Decision>,
) -> Result<Response> {
    let Form(form) = form.map_err(|_| INVALID)?;
    let allow = form.approved()?;
    let session = app.require(&headers, &form.csrf, false).await?;
    let service = app.clone();
    app.db
        .write(move |tx| {
            session.check(tx)?;
            let raw: String = tx
                .query_row(
                    "DELETE FROM pending WHERE hash=?1 AND session_hash=?2 AND
             expires>unixepoch() RETURNING request",
                    params![digest(&form.ticket), session.hash],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::bad("授权申请已失效，请回到客户端重新登录。"))?;
            let req: Authorization = serde_json::from_str(&raw).context("无效的授权记录")?;
            let client = service.oauth_client(&req.client_id)?;
            if !client.permits_redirect(&req.redirect_uri) {
                return Err(INVALID);
            }
            crate::audit::record(
                tx,
                &session.user.username,
                "reign",
                "oauth.authorize",
                if allow { "success" } else { "denied" },
                &client.id,
            )?;
            if !allow {
                return req.callback("error", "access_denied");
            }
            let scope = service.validate_scope(&client, req.scope.as_deref())?;
            let code = secret();
            tx.execute(
                "INSERT INTO
             codes(hash,user_id,client_id,redirect_uri,challenge,scope,expires)
             VALUES(?1,?2,?3,?4,?5,?6,unixepoch()+60)",
                params![
                    digest(&code),
                    session.user.id,
                    req.client_id,
                    req.redirect_uri,
                    req.code_challenge,
                    scope
                ],
            )?;
            req.callback("code", &code)
        })
        .await
}
