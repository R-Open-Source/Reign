use super::{INVALID, OAuthForm, authorize::Decision};
use crate::{
    Shared,
    auth::{digest, secret},
    error::{Error, Result},
    web,
};
use axum::{
    Form, Json,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
};

use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;

fn user_code() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut code: String = rand::random::<[u8; 8]>()
        .into_iter()
        .map(|b| ALPHABET[(b & 31) as usize] as char)
        .collect();
    code.insert(4, '-');
    code
}

fn normalized(code: &str) -> String {
    code.trim().replace(['-', ' '], "").to_ascii_uppercase()
}

#[derive(Deserialize)]
pub(super) struct DeviceRequest {
    client_id: String,
    scope: Option<String>,
}

pub(super) async fn issue(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    form: OAuthForm<DeviceRequest>,
) -> Result<Json<Value>> {
    let Form(form) = form.map_err(|_| INVALID)?;
    let client = app.oauth_client(&form.client_id)?;
    if !client.device_flow {
        return Err(Error::OAuth("unauthorized_client"));
    }
    if !app.limits.allow(format!("device:{}", peer.ip()), 60, 60) {
        return Err(Error::Api(StatusCode::TOO_MANY_REQUESTS, "slow_down"));
    }
    let scope = app.validate_scope(&client, form.scope.as_deref())?;
    let code = secret();
    let user_code = user_code();
    let hash = digest(&code);
    let user_hash = digest(&normalized(&user_code));
    sqlx::query(
        "INSERT INTO devices(hash,user_code_hash,client_id,scope,expires)
        VALUES($1,$2,$3,$4,floor(extract(epoch FROM now()))::bigint+600)",
    )
    .bind(hash)
    .bind(user_hash)
    .bind(form.client_id)
    .bind(scope)
    .execute(&app.db.pool)
    .await?;
    let uri = format!("{}/device", app.cfg.issuer);
    Ok(Json(json!({
        "device_code":code,"user_code":user_code,"verification_uri":uri,
        "verification_uri_complete":format!("{uri}?user_code={user_code}"),"expires_in":600,"interval":5
    })))
}

#[derive(Deserialize)]
pub(super) struct Lookup {
    user_code: Option<String>,
}

pub(super) async fn page(
    State(app): State<Shared>,
    headers: HeaderMap,
    uri: Uri,
    Query(form): Query<Lookup>,
) -> Result<Response> {
    let Some(session) = app.session(&headers).await? else {
        return Ok(web::login_form(&app, &headers, &uri.to_string(), None));
    };
    let Some(code) = form.user_code else {
        return Ok(web::device_input(None).into_response());
    };
    if !app
        .limits
        .allow(format!("lookup:{}", session.user.id), 10, 60)
    {
        return Err(Error::Page(
            StatusCode::TOO_MANY_REQUESTS,
            "尝试次数过多，请稍后再试。",
        ));
    }
    let mut code = normalized(&code);
    if code.len() != 8 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Ok(web::device_input(Some("请输入设备上显示的 8 位授权码。")).into_response());
    }
    let hash = digest(&code);
    let record:Option<(String,String)>=sqlx::query_as("SELECT client_id,scope FROM devices
        WHERE user_code_hash=$1 AND expires>EXTRACT(EPOCH FROM now()) AND user_id IS NULL AND NOT denied")
        .bind(hash).fetch_optional(&app.db.pool).await?;
    let Some((id, scope)) = record else {
        return Ok(web::device_input(Some("授权码无效或已过期，请重新申请。")).into_response());
    };
    let client = app.oauth_client(&id)?;
    if !client.device_flow {
        return Err(INVALID);
    }
    app.validate_scope(&client, Some(&scope))?;
    code.insert(4, '-');
    Ok(web::consent(&app, &session, &client, &scope, &code, Some(&code)).into_response())
}

pub(super) async fn decide(
    State(app): State<Shared>,
    headers: HeaderMap,
    form: OAuthForm<Decision>,
) -> Result<Response> {
    let Form(form) = form.map_err(|_| INVALID)?;
    let allow = form.approved()?;
    let session = app.require(&headers, &form.csrf, false).await?;
    if !app
        .limits
        .allow(format!("decision:{}", session.user.id), 10, 60)
    {
        return Err(Error::Page(
            StatusCode::TOO_MANY_REQUESTS,
            "操作频繁，请稍后再试。",
        ));
    }
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    let client:String=sqlx::query_scalar("UPDATE devices SET user_id=$1,denied=$2 WHERE user_code_hash=$3
        AND expires>EXTRACT(EPOCH FROM now()) AND user_id IS NULL AND NOT denied RETURNING client_id")
        .bind(&session.user.id).bind(!allow).bind(digest(&normalized(&form.ticket))).fetch_optional(&mut *tx).await?
        .ok_or_else(||Error::bad("授权码无效、已使用或已过期。"))?;
    crate::audit::record(
        &mut tx,
        &session.user.username,
        "reign",
        "oauth.device",
        if allow { "success" } else { "denied" },
        &client,
    )
    .await?;
    tx.commit().await?;
    Ok(if allow {
        web::message("设备已获授权", "回到发起登录的设备即可继续。")
    } else {
        web::message("已拒绝授权", "该设备无法访问你的账号。")
    }
    .into_response())
}
