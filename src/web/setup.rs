// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::{SESSION_AGE, views};
use crate::{
    Shared, audit,
    auth::{csrf, digest, equal, password_hash, secret, valid_username},
    error::{Error, Result},
};
use axum::{
    Form,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use maud::html;
use serde::Deserialize;
use std::{net::SocketAddr, sync::atomic::Ordering};
use zeroize::Zeroizing;

fn available(app: &Shared) -> Result<()> {
    if !app.setup_pending.load(Ordering::Acquire) {
        return Err(Error::Page(StatusCode::NOT_FOUND, "此实例已完成初始化。"));
    }
    Ok(())
}

pub(super) async fn form(State(app): State<Shared>, headers: HeaderMap) -> Result<Response> {
    available(&app)?;
    Ok(page(&app, &headers, None))
}

fn page(app: &Shared, headers: &HeaderMap, error: Option<&str>) -> Response {
    let nonce = app
        .cookie(headers, "login")
        .map(String::from)
        .unwrap_or_else(secret);
    let mut res = views::standalone("创建首位管理员", html! {
        p.lead { "使用部署终端的设置码创建自己的管理账号。随后可设置文件存储和客户端地址。" }
        @if let Some(text) = error { p.warning role="alert" { (text) } }
        form.stack.setup-form action="/admin/setup" method="post" {
            (views::csrf_input(&csrf(&nonce)))
            label { "一次性设置码"
                input required name="code" type="password" autocomplete="one-time-code" spellcheck="false" maxlength="64";
            }
            details.code-help {
                summary { "如何领取设置码？" }
                p { "在部署目录执行以下命令。设置码 15 分钟内有效，再次领取会使旧码失效。" }
                code { "docker compose exec -T reign /reign setup-code" }
            }
            label { "管理员账号"
                input required name="username" autocomplete="username" autocapitalize="none"
                    spellcheck="false" minlength="3" maxlength="48" placeholder="3 至 48 位，例如 admin";
            }
            label { "设置密码"
                input required type="password" name="password" autocomplete="new-password"
                    minlength="12" placeholder="至少 12 个字符";
            }
            label { "确认密码"
                input required type="password" name="confirm" autocomplete="new-password" minlength="12";
            }
            button.primary type="submit" { "创建管理员并登录" }
        }
    }).into_response();
    if error.is_some() {
        *res.status_mut() = StatusCode::BAD_REQUEST;
    }
    app.set_cookie(&mut res, "login", &nonce, 900);
    res
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Setup {
    code: String,
    csrf: String,
    username: String,
    password: String,
    confirm: String,
}

pub(super) async fn create(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Setup>,
) -> Result<Response> {
    available(&app)?;
    let code = Zeroizing::new(form.code);
    let password = Zeroizing::new(form.password);
    let confirmation = Zeroizing::new(form.confirm);
    let nonce = app.cookie(&headers, "login").ok_or_else(Error::forbidden)?;
    if !equal(&csrf(nonce), &form.csrf) {
        return Err(Error::forbidden());
    }
    if !app.limits.allow(format!("setup:{}", peer.ip()), 10, 60) {
        return Err(Error::Page(
            StatusCode::TOO_MANY_REQUESTS,
            "请稍后再尝试设置。",
        ));
    }
    let invalid = |message| Ok(page(&app, &headers, Some(message)));
    let name = form.username.trim();
    if !valid_username(name) {
        return invalid("账号需为 3 至 48 位英文字母、数字、点、横线或下划线。");
    }
    if password.chars().count() < 12 || password.len() > 256 {
        return invalid("密码至少需要 12 个字符，且不能超过 256 字节。");
    }
    if !equal(&password, &confirmation) {
        return invalid("两次输入的密码不同，请重新填写。");
    }
    let proof = digest(code.trim());
    let check: Option<String> = sqlx::query_scalar(
        "SELECT code_hash FROM reign_setup WHERE id=1 AND pending
          AND expires>extract(epoch FROM clock_timestamp()) AND code_hash IS NOT NULL",
    )
    .fetch_optional(&app.db.pool)
    .await?;
    if !check.is_some_and(|actual| equal(&actual, &proof)) {
        return invalid("设置码无效或已过期，请在部署终端重新领取。");
    }
    let hash = app.password_job(move || password_hash(&password)).await?;
    let session = secret();
    let mut tx = app.db.pool.begin().await?;
    // Recheck the current code under a row lock after the slow hash. A
    // concurrent setup, code rotation or expiry must make this request fail.
    let result = sqlx::query(
        "UPDATE reign_setup SET pending=false,code_hash=NULL,expires=NULL
         WHERE id=1 AND pending AND code_hash=$1 AND expires>extract(epoch FROM clock_timestamp())
         AND NOT EXISTS(SELECT FROM users)",
    )
    .bind(&proof)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(Error::Page(
            StatusCode::CONFLICT,
            "设置已完成或设置码已失效，请刷新页面。",
        ));
    }
    let id = crate::setup::first_admin(&mut tx, name, &hash, "setup").await?;
    sqlx::query("INSERT INTO sessions(hash,user_id,expires) VALUES($1,$2,floor(extract(epoch FROM now()))::bigint+$3)")
        .bind(digest(&session)).bind(id).bind(i64::from(SESSION_AGE)).execute(&mut *tx).await?;
    audit::record(&mut tx, name, "reign", "account.login", "success", "").await?;
    tx.commit().await?;
    app.setup_pending.store(false, Ordering::Release);
    let mut response = Redirect::to("/admin/storage?welcome=1").into_response();
    app.set_cookie(&mut response, "session", &session, SESSION_AGE);
    app.set_cookie(&mut response, "login", "", 0);
    Ok(response)
}
