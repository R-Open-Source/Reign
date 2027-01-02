mod connect;
mod data;
mod history;
mod services;
mod setup;
mod storage;
mod views;
pub use views::{consent, device_input, login_form, message};

use crate::{
    Shared,
    auth::{User, csrf, digest, equal, password_hash, secret, valid_username},
    error::{Error, Result},
};
use axum::{
    Form, Router,
    extract::{ConnectInfo, Query, State},
    http::{HeaderMap, StatusCode, Uri, header::CONTENT_TYPE},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};

use serde::Deserialize;
use std::net::SocketAddr;

const SESSION_AGE: u32 = 12 * 3600;

pub fn router() -> Router<Shared> {
    Router::new()
        .merge(connect::router())
        .route("/admin/setup", get(setup::form).post(setup::create))
        .route(
            "/admin/storage",
            get(storage::home).post(storage::configure),
        )
        .merge(services::router())
        .merge(data::router())
        .merge(history::router())
        .route(
            "/resources.js",
            get(async || {
                (
                    [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("resources.js"),
                )
            }),
        )
        .route("/", get(home))
        .route(
            "/account.js",
            get(async || {
                (
                    [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("account.js"),
                )
            }),
        )
        .route("/login", get(login_page).post(login))
        .route("/logout", post(logout))
        .route("/account/password", post(password))
        .route("/account/revoke", post(revoke))
        .route("/admin/users", get(users).post(create_user))
        .route("/admin/users/access", post(access))
        .route("/admin/modules", get(modules))
        .route("/admin/modules/reload", post(reload))
        .route(
            "/style.css",
            get(async || {
                (
                    [(CONTENT_TYPE, "text/css; charset=utf-8")],
                    include_str!("style.css"),
                )
            }),
        )
        .route(
            "/mark.svg",
            get(async || ([(CONTENT_TYPE, "image/svg+xml")], include_str!("mark.svg"))),
        )
        .route(
            "/identity.svg",
            get(async || {
                (
                    [(CONTENT_TYPE, "image/svg+xml")],
                    include_str!("identity.svg"),
                )
            }),
        )
}

fn safe_next(next: &str) -> &str {
    if let Ok(uri) = next.parse::<Uri>()
        && uri.scheme().is_none()
        && uri.authority().is_none()
        && matches!(
            uri.path(),
            "/oauth/authorize"
                | "/device"
                | "/admin/users"
                | "/admin/connect"
                | "/admin/storage"
                | "/admin/modules"
                | "/admin/services"
                | "/admin/data"
                | "/admin/logs"
                | "/admin/audit"
        )
        && next.starts_with('/')
        && !next.contains('\\')
        && next.len() <= 8192
    {
        next
    } else {
        "/"
    }
}

async fn login_page(State(app): State<Shared>, headers: HeaderMap) -> Result<Response> {
    if app.session(&headers).await?.is_some() {
        return Ok(Redirect::to("/").into_response());
    }
    Ok(login_form(&app, &headers, "/", None))
}

#[derive(Deserialize)]
struct Login {
    username: String,
    password: String,
    csrf: String,
    next: String,
}

async fn login(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<Login>,
) -> Result<Response> {
    let login_token = app.cookie(&headers, "login").ok_or_else(Error::forbidden)?;
    if !equal(&csrf(login_token), &form.csrf) {
        return Err(Error::forbidden());
    }
    let next = safe_next(&form.next).to_owned();
    let Some((id, password, actor)) = app
        .authenticate_password(peer.ip(), &form.username, form.password)
        .await?
    else {
        let mut res = login_form(
            &app,
            &headers,
            &next,
            Some("用户名或密码不正确，或账号已停用。"),
        );
        *res.status_mut() = StatusCode::UNAUTHORIZED;
        return Ok(res);
    };
    let session = secret();
    let hash = digest(&session);
    let old = app.cookie(&headers, "session").map(digest);
    let mut tx = app.db.pool.begin().await?;
    sqlx::query("DELETE FROM sessions WHERE hash=$1")
        .bind(old)
        .execute(&mut *tx)
        .await?;
    let count = sqlx::query(
        "INSERT INTO sessions(hash,user_id,expires)
        SELECT $1,id,floor(extract(epoch FROM now()))::bigint+$2 FROM users
        WHERE id=$3 AND active AND password_hash=$4 FOR SHARE",
    )
    .bind(hash)
    .bind(i64::from(SESSION_AGE))
    .bind(id)
    .bind(password)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if count != 1 {
        return Err(Error::forbidden());
    }
    crate::audit::record(&mut tx, &actor, "reign", "account.login", "success", "").await?;
    tx.commit().await?;
    let mut res = Redirect::to(&next).into_response();
    app.set_cookie(&mut res, "session", &session, SESSION_AGE);
    app.set_cookie(&mut res, "login", "", 0);
    Ok(res)
}

#[derive(Deserialize)]
struct Action {
    csrf: String,
}

async fn logout(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Action>,
) -> Result<Response> {
    let session = app.require(&headers, &form.csrf, false).await?;
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    sqlx::query("DELETE FROM sessions WHERE hash=$1")
        .bind(&session.hash)
        .execute(&mut *tx)
        .await?;
    crate::audit::record(
        &mut tx,
        &session.user.username,
        "reign",
        "account.logout",
        "success",
        "",
    )
    .await?;
    tx.commit().await?;
    let mut res = Redirect::to("/login").into_response();
    app.set_cookie(&mut res, "session", "", 0);
    Ok(res)
}

#[derive(Deserialize)]
struct Password {
    csrf: String,
    current: String,
    password: String,
    confirm: String,
}

async fn password(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Password>,
) -> Result<Response> {
    let session = app.require(&headers, &form.csrf, false).await?;
    if !app
        .limits
        .allow(format!("password:{}", session.user.id), 8, 60)
    {
        return Err(Error::Page(
            StatusCode::TOO_MANY_REQUESTS,
            "尝试次数过多，请稍后再试。",
        ));
    }
    let id = session.user.id.clone();
    let old: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id=$1")
        .bind(id)
        .fetch_one(&app.db.pool)
        .await?;
    if !app.verify(form.current, Some(old)).await? {
        return Err(Error::bad("当前密码不正确。"));
    }
    if form.password != form.confirm {
        return Err(Error::bad("两次输入的新密码不一致。"));
    }
    let hash = app
        .password_job(move || password_hash(&form.password))
        .await?;
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    sqlx::query("UPDATE users SET password_hash=$1 WHERE id=$2")
        .bind(hash)
        .bind(&session.user.id)
        .execute(&mut *tx)
        .await?;
    crate::audit::record(
        &mut tx,
        &session.user.username,
        "reign",
        "account.password",
        "success",
        "",
    )
    .await?;
    tx.commit().await?;
    let mut res = message("密码已更新", "所有设备已退出，请用新密码重新登录。").into_response();
    app.set_cookie(&mut res, "session", "", 0);
    Ok(res)
}

pub struct Grant {
    id: String,
    client: String,
    scope: String,
    created: i64,
    expires: i64,
    origin_ip: Option<String>,
    method: Option<String>,
    platform: Option<String>,
    last_ip: Option<String>,
    transport: Option<String>,
    last_seen: Option<i64>,
}

async fn home(State(app): State<Shared>, headers: HeaderMap) -> Result<Response> {
    let Some(session) = app.session(&headers).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    use sqlx::Row;
    let grants = sqlx::query(
        "SELECT id,client_id,scope,created,expires,host(origin_ip) AS origin_ip,login_method,platform,
                host(last_ip) AS last_ip,last_transport,last_seen
           FROM grants WHERE user_id=$1 AND expires>EXTRACT(EPOCH FROM now())
           ORDER BY coalesce(last_seen,created) DESC,created DESC,id")
        .bind(&session.user.id)
        .try_map(|row: sqlx::postgres::PgRow| Ok(Grant {
            id: row.try_get("id")?,
            client: row.try_get("client_id")?,
            scope: row.try_get("scope")?,
            created: row.try_get("created")?,
            expires: row.try_get("expires")?,
            origin_ip: row.try_get("origin_ip")?,
            method: row.try_get("login_method")?,
            platform: row.try_get("platform")?,
            last_ip: row.try_get("last_ip")?,
            transport: row.try_get("last_transport")?,
            last_seen: row.try_get("last_seen")?,
        }))
        .fetch_all(&app.db.pool).await?;
    Ok(views::account(&app, &session, &grants).into_response())
}

#[derive(Deserialize)]
struct Revoke {
    csrf: String,
    grant: String,
}

async fn revoke(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Revoke>,
) -> Result<Redirect> {
    let session = app.require(&headers, &form.csrf, false).await?;
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    let client: Option<String> =
        sqlx::query_scalar("DELETE FROM grants WHERE id=$1 AND user_id=$2 RETURNING client_id")
            .bind(form.grant)
            .bind(&session.user.id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(client) = client {
        crate::audit::record(
            &mut tx,
            &session.user.username,
            "reign",
            "grant.revoke",
            "success",
            &client,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Redirect::to("/"))
}

#[derive(Deserialize, Default)]
struct Notice {
    done: Option<String>,
}

async fn users(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(notice): Query<Notice>,
) -> Result<Response> {
    let Some(session) = app.session(&headers).await? else {
        return Ok(login_form(&app, &headers, "/admin/users", None));
    };
    if !session.user.admin {
        return Err(Error::forbidden());
    }
    let rows = sqlx::query(
        "SELECT id,username,display_name,admin,active FROM users ORDER BY created DESC,username",
    )
    .fetch_all(&app.db.pool)
    .await?;
    let list = rows
        .iter()
        .map(User::row)
        .collect::<sqlx::Result<Vec<_>>>()?;
    Ok(views::users(&session, &list, notice.done.as_deref()).into_response())
}

#[derive(Deserialize)]
struct NewUser {
    csrf: String,
    username: String,
    display_name: String,
    password: String,
    role: String,
}

async fn create_user(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<NewUser>,
) -> Result<Redirect> {
    let session = app.require(&headers, &form.csrf, true).await?;
    let username = form.username.trim().to_string();
    let mut display_name = form.display_name.trim().to_string();
    if !valid_username(&username) {
        return Err(Error::bad(
            "用户名需为 3 至 48 位英文字母、数字、点、横线或下划线。",
        ));
    }
    if display_name.is_empty() {
        display_name = username.clone();
    }
    if display_name.chars().count() > 64 {
        return Err(Error::bad("显示名称不能超过 64 个字符。"));
    }
    let admin = match form.role.as_str() {
        "admin" => true,
        "member" => false,
        _ => return Err(Error::bad("无效角色。")),
    };
    let hash = app
        .password_job(move || password_hash(&form.password))
        .await?;
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    let result = sqlx::query(
        "INSERT INTO users(id,username,display_name,password_hash,admin)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING",
    )
    .bind(secret())
    .bind(&username)
    .bind(display_name)
    .bind(hash)
    .bind(admin)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Err(Error::bad("用户名已存在。"));
    }
    crate::audit::record(
        &mut tx,
        &session.user.username,
        "reign",
        if admin {
            "admin.create"
        } else {
            "member.create"
        },
        "success",
        &username,
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/admin/users?done=created"))
}

#[derive(Deserialize)]
struct Access {
    csrf: String,
    user_id: String,
    action: String,
}

async fn access(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Access>,
) -> Result<Redirect> {
    let session = app.require(&headers, &form.csrf, true).await?;
    if session.user.id == form.user_id {
        return Err(Error::bad("管理员不能修改自己的角色或停用自己。"));
    }
    let sql = match form.action.as_str() {
        "disable" => "UPDATE users SET active=false WHERE id=$1 AND active",
        "enable" => "UPDATE users SET active=true WHERE id=$1 AND NOT active",
        "promote" => "UPDATE users SET admin=true WHERE id=$1 AND NOT admin",
        "demote" => "UPDATE users SET admin=false WHERE id=$1 AND admin",
        _ => return Err(Error::bad("无效操作。")),
    };
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    let target: String = sqlx::query_scalar(&format!("{sql} RETURNING username"))
        .bind(&form.user_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| Error::bad("用户不存在或状态已变化，请刷新页面。"))?;
    crate::audit::record(
        &mut tx,
        &session.user.username,
        "reign",
        &format!("user.{}", form.action),
        "success",
        &target,
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/admin/users?done=updated"))
}

async fn modules(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(notice): Query<Notice>,
) -> Result<Response> {
    let Some(session) = app.session(&headers).await? else {
        return Ok(login_form(&app, &headers, "/admin/modules", None));
    };
    if !session.user.admin {
        return Err(Error::forbidden());
    }
    Ok(views::modules(&app, &session, notice.done.as_deref() == Some("reload")).into_response())
}

async fn reload(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Action>,
) -> Result<Redirect> {
    let session = app.require(&headers, &form.csrf, true).await?;
    app.reload(session).await?;
    Ok(Redirect::to("/admin/modules?done=reload"))
}

#[cfg(test)]
mod tests {
    use super::safe_next;

    #[test]
    fn login_resumes_local_requests_only() {
        for next in [
            "/oauth/authorize?state=123",
            "/device?user_code=ABCD-EFGH",
            "/admin/users",
        ] {
            assert_eq!(safe_next(next), next);
        }
        for next in [
            "//bad.example.org/device",
            "https://other.example.org/device",
            "/\\other.example.org",
            "/logout",
            "/device/../other",
        ] {
            assert_eq!(safe_next(next), "/");
        }
    }
}
