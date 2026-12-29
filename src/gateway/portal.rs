// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Private browser access on the public Route listener. Device admission and
//! browser account privileges are independent. Only enumerated operations
//! can reach the in-process account handlers, never an external target.
use super::tls::Authority;
use crate::{
    Shared,
    auth::{digest, secret},
    config::Config,
    db::Db,
};
use anyhow::{Result, ensure};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, header},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reign_portal::{ENDPOINTS, Endpoint, Input, Output, Profile};
use route::{Admission, Call, Code, Open, Principal, SessionInfo, Stream};
use rusqlite::{OptionalExtension, params};
use std::{io::IsTerminal, net::SocketAddr, sync::Arc};
use tower::ServiceExt;

pub async fn create(
    cfg: &Config,
    db: &Db,
    name: String,
    address: SocketAddr,
    management: bool,
) -> Result<()> {
    ensure!(
        reign_package::valid_id(&name),
        "设备名应为小写字母、数字或短横线"
    );
    ensure!(
        !std::io::stdout().is_terminal(),
        "入口文件包含设备密钥，请将输出重定向到权限为 600 的文件"
    );
    ensure!(
        cfg.issuer.starts_with("http://localhost:"),
        "私有入口需要使用 localhost 浏览器地址"
    );
    let root = Authority::public(cfg, db).await?;
    let profile = Profile {
        version: 1,
        issuer: cfg.issuer.clone(),
        address,
        ca_der: B64.encode(root.cert.as_ref()),
        key: secret(),
    };
    profile.config(false)?;
    let hash = digest(&profile.key);
    db.write(move |tx| {
        let added = tx.execute(
            "INSERT OR IGNORE INTO portals(name,secret_hash,management) VALUES(?1,?2,?3)",
            params![name, hash, management],
        )?;
        if added != 1 {
            return Err(crate::error::Error::bad("同名入口已存在。"));
        }
        crate::audit::record(
            tx,
            "cli",
            "reign",
            if management {
                "portal.create.management"
            } else {
                "portal.create"
            },
            "success",
            &name,
        )?;
        Ok(())
    })
    .await
    .map_err(crate::cli_error)?;
    serde_json::to_writer(std::io::stdout().lock(), &profile)?;
    Ok(())
}

pub async fn revoke(db: &Db, name: String) -> Result<()> {
    let n = db
        .write(move |tx| {
            let n = tx.execute("DELETE FROM portals WHERE name=?1", [&name])?;
            if n == 1 {
                crate::audit::record(tx, "cli", "reign", "portal.revoke", "success", &name)?;
            }
            Ok(n)
        })
        .await
        .map_err(crate::cli_error)?;
    ensure!(n == 1, "找不到该入口");
    println!("已撤销入口");
    Ok(())
}

pub async fn list(db: &Db) -> Result<()> {
    let rows = db
        .run(|db| {
            let mut stmt = db.prepare(
                "SELECT name,management,datetime(created,'unixepoch') FROM portals ORDER BY name",
            )?;
            Ok(stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, bool>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
        .map_err(crate::cli_error)?;
    for (name, management, created) in rows {
        println!(
            "{name}  {}  {created} UTC",
            if management {
                "账号和管理"
            } else {
                "仅账号"
            }
        );
    }
    Ok(())
}

pub async fn privilege(db: &Db, hash: String) -> Option<bool> {
    db.run(move |db| {
        Ok(db
            .query_row(
                "SELECT management FROM portals WHERE secret_hash=?1",
                [hash],
                |r| r.get(0),
            )
            .optional()?)
    })
    .await
    .ok()
    .flatten()
}

pub struct Access {
    hash: String,
    management: bool,
    router: Router,
}

pub async fn authenticate(app: &Shared, hash: String) -> route::Result<Principal> {
    let management = privilege(&app.db, hash.clone())
        .await
        .ok_or(Code::Unauthenticated)?;
    let mut principal = Principal::new(digest(&format!("portal:{hash}")), secret(), 3_600_000);
    principal.claims = Some(Arc::new(Access {
        hash,
        management,
        router: crate::account_router(app.clone()),
    }));
    Ok(principal)
}

pub fn access(session: &SessionInfo) -> Option<&Access> {
    session.principal.as_ref()?.claims.as_ref()?.downcast_ref()
}

fn endpoint(o: &Open) -> route::Result<&'static Endpoint> {
    ENDPOINTS
        .iter()
        .find(|e| e.operation == o.operation)
        .ok_or(Code::Forbidden)
}

pub async fn admit(app: &Shared, access: &Access, o: &Open) -> route::Result<Admission> {
    let ep = endpoint(o)?;
    let mut expected = ep.open();
    expected.budget_ms = expected.budget_ms.min(o.budget_ms);
    if o != &expected || (ep.management() && !access.management) {
        return Err(Code::Forbidden);
    }
    if privilege(&app.db, access.hash.clone()).await != Some(access.management) {
        return Err(Code::Revoked);
    }
    let mut admission = Admission::new(secret(), o.budget_ms);
    admission.limits = reign_portal::limits();
    Ok(admission)
}

pub async fn dispatch(
    app: &Shared,
    access: &Access,
    call: &Call,
    stream: &mut Stream,
) -> route::Result<()> {
    let ep = endpoint(&call.open)?;
    let input: Input = reign_portal::receive_meta(stream).await?;
    let mut uri = ep.path.to_string();
    if let Some(query) = input.query {
        if query.len() > 8192 || query.contains('#') {
            return Err(Code::InvalidArgument);
        }
        uri.push('?');
        uri.push_str(&query);
    }
    let origin = &app.cfg.issuer;
    let host = origin.strip_prefix("http://").ok_or(Code::Forbidden)?;
    let mut req = Request::builder()
        .method(ep.method)
        .uri(uri)
        .header(header::HOST, host)
        .extension(ConnectInfo(call.session.peer.address));
    for (name, token) in [("session", input.session), ("login", input.login)] {
        if let Some(value) = token {
            if value.len() != 43
                || !value
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(&c))
            {
                return Err(Code::InvalidArgument);
            }
            req = req.header(header::COOKIE, format!("reign_{name}={value}"));
        }
    }
    if ep.method == "POST" {
        req = req.header(header::ORIGIN, origin).header(
            header::CONTENT_TYPE,
            if ep.upload() {
                "application/octet-stream"
            } else {
                "application/x-www-form-urlencoded"
            },
        );
    }
    let _upload = if ep.upload() {
        let csrf = input.csrf.as_deref().ok_or(Code::Forbidden)?;
        req = req.header("x-reign-csrf", csrf);
        let headers = req.headers_ref().ok_or(Code::InvalidArgument)?;
        // Bound untrusted buffering independently from the service staging lock.
        app.require(headers, csrf, true)
            .await
            .map_err(|_| Code::Forbidden)?;
        Some(app.portal_upload.try_acquire().map_err(|_| Code::Busy)?)
    } else {
        None
    };
    let body = reign_portal::receive_body(stream, ep.max_body()).await?;
    if privilege(&app.db, access.hash.clone()).await != Some(access.management) {
        return Err(Code::Revoked);
    }
    let request = req
        .body(Body::from(body))
        .map_err(|_| Code::InvalidArgument)?;
    let response = access
        .router
        .clone()
        .oneshot(request)
        .await
        .map_err(|_| Code::Internal)?;
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        if reign_portal::allowed_header(name.as_str()) {
            headers.push((
                name.as_str().to_owned(),
                value.to_str().map_err(|_| Code::Internal)?.to_owned(),
            ));
        }
    }
    let head = Output {
        status: response.status().as_u16(),
        headers,
    };
    let bytes = to_bytes(response.into_body(), reign_portal::MAX_RESPONSE)
        .await
        .map_err(|_| Code::TooLarge)?;
    reign_portal::send(stream, &head, &bytes).await
}
