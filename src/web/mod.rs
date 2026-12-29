mod data;
mod history;
mod services;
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
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use std::net::SocketAddr;

const SESSION_AGE: u32 = 12 * 3600;

pub fn router() -> Router<Shared> {
    Router::new()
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
    let username = form.username.trim().to_ascii_lowercase();
    if !app.limits.allow(format!("login-ip:{}", peer.ip()), 120, 60)
        || !app
            .limits
            .allow(format!("login-user:{}", digest(&username)), 10, 60)
    {
        return Err(Error::Page(
            StatusCode::TOO_MANY_REQUESTS,
            "尝试次数过多，请一分钟后再登录。",
        ));
    }
    let row = app
        .db
        .run(move |db| {
            Ok(db
                .query_row(
                    "SELECT id,password_hash FROM users WHERE username=?1 AND active",
                    [&username],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            username.clone(),
                        ))
                    },
                )
                .optional()?)
        })
        .await?;
    if !app
        .verify(form.password, row.as_ref().map(|r| r.1.clone()))
        .await?
    {
        app.db
            .write(|tx| {
                crate::audit::record(tx, "anonymous", "reign", "account.login", "denied", "")?;
                Ok(())
            })
            .await?;
        let mut res = login_form(
            &app,
            &headers,
            &next,
            Some("用户名或密码不正确，或账号已停用。"),
        );
        *res.status_mut() = StatusCode::UNAUTHORIZED;
        return Ok(res);
    }
    let (id, password, actor) = row.ok_or_else(Error::forbidden)?;
    let session = secret();
    let hash = digest(&session);
    let old = app.cookie(&headers, "session").map(digest);
    app.db
        .write(move |tx| {
            tx.execute("DELETE FROM sessions WHERE hash=?1", [old])?;
            let count = tx.execute(
                "INSERT INTO sessions(hash,user_id,expires) SELECT ?1,id,unixepoch()+?2
             FROM users WHERE id=?3 AND active AND password_hash=?4",
                params![hash, SESSION_AGE, id, password],
            )?;
            if count != 1 {
                return Err(Error::forbidden());
            }
            crate::audit::record(tx, &actor, "reign", "account.login", "success", "")?;
            Ok(())
        })
        .await?;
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
    app.db
        .write(move |tx| {
            session.check(tx)?;
            tx.execute("DELETE FROM sessions WHERE hash=?1", [session.hash])?;
            crate::audit::record(
                tx,
                &session.user.username,
                "reign",
                "account.logout",
                "success",
                "",
            )?;
            Ok(())
        })
        .await?;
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
    let old = app
        .db
        .run(move |db| {
            Ok(
                db.query_row("SELECT password_hash FROM users WHERE id=?1", [id], |r| {
                    r.get(0)
                })?,
            )
        })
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
    app.db
        .write(move |tx| {
            session.check(tx)?;
            tx.execute(
                "UPDATE users SET password_hash=?1 WHERE id=?2",
                params![hash, session.user.id],
            )?;
            crate::audit::record(
                tx,
                &session.user.username,
                "reign",
                "account.password",
                "success",
                "",
            )?;
            Ok(())
        })
        .await?;
    let mut res = message("密码已更新", "所有设备已退出，请用新密码重新登录。").into_response();
    app.set_cookie(&mut res, "session", "", 0);
    Ok(res)
}

pub struct Grant {
    id: String,
    client: String,
    scope: String,
    created: i64,
}

async fn home(State(app): State<Shared>, headers: HeaderMap) -> Result<Response> {
    let Some(session) = app.session(&headers).await? else {
        return Ok(Redirect::to("/login").into_response());
    };
    let id = session.user.id.clone();
    let grants = app
        .db
        .run(move |db| {
            let mut q = db.prepare(
                "SELECT id,client_id,scope,created FROM grants WHERE user_id=?1 AND
             expires>unixepoch() ORDER BY created DESC",
            )?;
            Ok(q.query_map([id], |r| {
                Ok(Grant {
                    id: r.get(0)?,
                    client: r.get(1)?,
                    scope: r.get(2)?,
                    created: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await?;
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
    app.db
        .write(move |tx| {
            session.check(tx)?;
            let target: Option<String> = tx
                .query_row(
                    "DELETE FROM grants WHERE id=?1 AND user_id=?2 RETURNING client_id",
                    params![form.grant, session.user.id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(client) = target {
                crate::audit::record(
                    tx,
                    &session.user.username,
                    "reign",
                    "grant.revoke",
                    "success",
                    &client,
                )?;
            }
            Ok(())
        })
        .await?;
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
    let list = app
        .db
        .run(move |db| {
            let mut q = db.prepare(
                "SELECT id,username,display_name,admin,active FROM users ORDER BY created
             DESC,username",
            )?;
            Ok(q.query_map([], User::row)?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await?;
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
    app.db
        .write(move |tx| {
            session.check(tx)?;
            let inserted = tx.execute(
                "INSERT INTO users(id,username,display_name,password_hash,admin)
             VALUES(?1,?2,?3,?4,?5) ON CONFLICT(username) DO NOTHING",
                params![secret(), username, display_name, hash, admin],
            )?;
            if inserted != 1 {
                return Err(Error::bad("用户名已存在。"));
            }
            crate::audit::record(
                tx,
                &session.user.username,
                "reign",
                if admin {
                    "admin.create"
                } else {
                    "member.create"
                },
                "success",
                &username,
            )?;
            Ok(())
        })
        .await?;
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
        "disable" => "UPDATE users SET active=0 WHERE id=?1 AND active",
        "enable" => "UPDATE users SET active=1 WHERE id=?1 AND NOT active",
        "promote" => "UPDATE users SET admin=1 WHERE id=?1 AND NOT admin",
        "demote" => "UPDATE users SET admin=0 WHERE id=?1 AND admin",
        _ => return Err(Error::bad("无效操作。")),
    };
    app.db
        .write(move |tx| {
            session.check(tx)?;
            let target: String = tx
                .query_row(&format!("{sql} RETURNING username"), [form.user_id], |r| {
                    r.get(0)
                })
                .optional()?
                .ok_or_else(|| Error::bad("用户不存在或状态已变化，请刷新页面。"))?;
            crate::audit::record(
                tx,
                &session.user.username,
                "reign",
                &format!("user.{}", form.action),
                "success",
                &target,
            )?;
            Ok(())
        })
        .await?;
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
