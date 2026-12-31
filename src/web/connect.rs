// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Administrator-controlled, shareable server entries. No URL or request
//! header is allowed to supply an address to the QR renderer or signer.
use super::views::{csrf_input, login_form, shell};
use crate::{
    Shared, audit,
    auth::Session,
    error::{Error, Result},
    gateway::addresses,
};
use axum::{
    Form, Router,
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use maud::{Html, html};
use reign_link::{ServerLink, direct_address};
use serde::Deserialize;

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/admin/connect", get(home).post(save))
        .route("/admin/connect/invite", post(invite))
        .route(
            "/admin/connect.js",
            get(async || {
                (
                    [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("connect.js"),
                )
            }),
        )
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Network {
    Public,
    Lan,
}
impl Network {
    fn key(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Lan => "lan",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Public => "公网",
            Self::Lan => "内网",
        }
    }
}

struct Entries {
    public: Option<String>,
    lan: Option<String>,
    revision: i64,
}
impl Entries {
    fn uri(&self, network: Network) -> Option<&str> {
        match network {
            Network::Public => self.public.as_deref(),
            Network::Lan => self.lan.as_deref(),
        }
    }

    async fn read(db: &mut sqlx::PgConnection, app: &Shared) -> Result<Self> {
        let (mut public, lan, revision): (Option<String>, Option<String>, i64) = sqlx::query_as(
            "SELECT public_uri,lan_uri,revision FROM reign_setup WHERE id=1 AND NOT pending",
        )
        .fetch_one(db)
        .await?;
        if revision == 0 && public.is_none() {
            public = app.cfg.route_public.clone();
        }
        Ok(Self {
            public,
            lan,
            revision,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    network: Option<Network>,
    welcome: Option<u8>,
    saved: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    csrf: String,
    revision: i64,
    public: String,
    lan: String,
}
fn address(input: &str) -> Result<Option<String>> {
    let uri = input.trim();
    if uri.is_empty() {
        return Ok(None);
    }
    direct_address(uri)
        .map(Some)
        .map_err(|_| Error::bad("请填写 route://主机:端口，不含指纹、登录信息、路径或查询参数。"))
}

async fn save(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Settings>,
) -> Result<Redirect> {
    let session = app.require(&headers, &form.csrf, true).await?;
    let public = address(&form.public)?;
    let lan = address(&form.lan)?;
    if public.is_none() && lan.is_none() {
        return Err(Error::bad("请至少填写一个可访问的 Route 地址。"));
    }
    if public == lan {
        return Err(Error::bad("两个地址相同，保留一个即可。"));
    }
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    let n = sqlx::query(
        "UPDATE reign_setup SET public_uri=$1,lan_uri=$2,revision=revision+1
         WHERE id=1 AND NOT pending AND revision=$3",
    )
    .bind(public)
    .bind(lan)
    .bind(form.revision)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if n != 1 {
        return Err(stale());
    }
    audit::record(
        &mut tx,
        &session.user.username,
        "reign",
        "connect.addresses",
        "success",
        "",
    )
    .await?;
    tx.commit().await?;
    Ok(Redirect::to("/admin/connect?saved=1"))
}

fn stale() -> Error {
    Error::Page(StatusCode::CONFLICT, "接入地址已更改，请刷新页面再操作。")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    csrf: String,
    revision: i64,
    network: Network,
    device_public: String,
    days: u16,
}

async fn invite(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Issue>,
) -> Result<Response> {
    let session = app.require(&headers, &form.csrf, true).await?;
    if !app
        .limits
        .allow(format!("connect:{}", session.user.id), 30, 60)
    {
        return Err(Error::Page(
            StatusCode::TOO_MANY_REQUESTS,
            "签发次数过多，请稍后再试。",
        ));
    }
    let public = addresses::device_key(form.device_public.trim())
        .map_err(|_| Error::bad("请粘贴手机显示的 43 位设备公钥。"))?;
    if !(1..=365).contains(&form.days) {
        return Err(Error::bad("有效期须为 1 至 365 天。"));
    }
    let mut tx = app.db.pool.begin().await?;
    session.check(&mut tx).await?;
    let current: i64 = sqlx::query_scalar("SELECT revision FROM reign_setup WHERE id=1 FOR SHARE")
        .fetch_one(&mut *tx)
        .await?;
    if current != form.revision {
        return Err(stale());
    }
    let entries = Entries::read(&mut tx, &app).await?;
    let target = entries.uri(form.network).ok_or_else(stale)?;
    let (link, expires) = addresses::device_link(&app.cfg, &mut tx, &public, target, form.days)
        .await
        .map_err(|_| Error::bad("无法签发，请检查设备公钥和服务器证书。"))?;
    let device = reign_link::device_public_key(&public);
    let until =
        chrono::DateTime::from_timestamp(expires, 0).ok_or_else(|| Error::bad("到期时间无效。"))?;
    let text = link.to_string();
    let code = image(&text)?;
    audit::record(
        &mut tx,
        &session.user.username,
        "reign",
        "connect.issue",
        "success",
        &reign_package::hash(&public)[..16],
    )
    .await?;
    tx.commit().await?;
    let back = format!("/admin/connect?network={}", form.network.key());
    Ok(shell(&session, "连接客户端", html! {
        script src="/admin/connect.js" defer {}
        section.pair-result {
            div.pair-heading {
                div {
                    h2 { "设备专属码" }
                    p { (form.network.label()) "入口 · 有效至 " (until.format("%Y-%m-%d %H:%M UTC")) }
                }
                a href=(back) { "返回接入设置" }
            }
            (qr(&code, true))
            p.scan-note { "请用提交公钥的那台设备扫描。扫码后仍需登录并确认应用权限。" }
            div.recipient {
                span { "设备公钥" }
                code { (device) }
            }
            (copy_value("device-link", "加密链接", &text, "复制加密链接"))
            details.legacy-pin {
                summary { "核对入口身份" }
                p { "入口 ID" }
                code { (link.id()) }
                (copy_value("pairing-pin", "配对指纹", link.fingerprint(), "复制配对指纹"))
            }
            p.mini-note { "此码不含设备私钥。请及时保存，关闭后需重新签发。服务器地址或叶证书变更时也需要重新签发。" }
        }
    }).into_response())
}

async fn home(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(page): Query<Page>,
) -> Result<Response> {
    let Some(session) = app.session(&headers).await? else {
        return Ok(login_form(&app, &headers, "/admin/connect", None));
    };
    if !session.user.admin {
        return Err(Error::forbidden());
    }
    let entries = Entries::read(&mut *app.db.pool.acquire().await?, &app).await?;
    let network = page.network.unwrap_or(if entries.public.is_some() {
        Network::Public
    } else {
        Network::Lan
    });
    let start = entries.public.is_none() && entries.lan.is_none();
    let content = if start {
        html! {}
    } else {
        let uri = entries.uri(network).ok_or_else(stale)?;
        let root = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&app.gateway.public_ca)
            .map_err(|_| Error::bad("无法读取服务器证书。"))?;
        let link = ServerLink::new(uri, &reign_package::hash(&root))?;
        direct(&session, &entries, network, &link)?
    };
    Ok(shell(&session, "连接客户端", html! {
        script src="/admin/connect.js" defer {}
        @if page.welcome == Some(1) {
            p.notice role="status" { "管理员账号已创建。请设置客户端能访问的地址，也可以稍后再回来。" }
        } @else if page.saved == Some(1) {
            p.notice role="status" { "已保存地址，请在下方核对二维码。" }
        }
        (content)
        details.block.entry-settings open[start] {
            summary { "设置接入地址" }
            p { "至少填一项。这里的地址用于生成链接和二维码，不会更改监听端口或转发规则。" }
            form.stack action="/admin/connect" method="post" {
                (csrf_input(&session.csrf))
                input type="hidden" name="revision" value=(entries.revision);
                label { "公网 Route 地址"
                    input type="text" name="public" autocomplete="off" inputmode="url" autocapitalize="none"
                        spellcheck="false" maxlength="512" placeholder="route://edge.example.org:8788"
                        value=(entries.public.as_deref().unwrap_or_default());
                }
                label { "内网 Route 地址"
                    input type="text" name="lan" autocomplete="off" inputmode="url" autocapitalize="none"
                        spellcheck="false" maxlength="512" placeholder="route://192.168.1.50:8788"
                        value=(entries.lan.as_deref().unwrap_or_default());
                }
                button.primary type="submit" { "保存并生成二维码" }
            }
        }
    }).into_response())
}

fn image(text: &str) -> Result<String> {
    let png = crate::qr::png(text)?;
    Ok(format!("data:image/png;base64,{}", STANDARD.encode(png)))
}

fn qr(code: &str, device: bool) -> Html {
    let (alt, file) = if device {
        ("本机公钥对应的设备专属二维码", "reign-device.png")
    } else {
        ("包含服务器地址和证书指纹的二维码", "reign-server.png")
    };
    html! {
        figure.server-qr {
            img src=(code) alt=(alt);
            figcaption { a href=(code) download=(file) { "保存二维码" } }
        }
    }
}

fn copy_value(id: &str, label: &str, text: &str, action: &str) -> Html {
    html! {
        div.entry-copy {
            label for=(id) { (label) }
            div.copy-line {
                input id=(id) type="text" readonly value=(text) spellcheck="false";
                button type="button" data-copy=(id) aria-label=(action) { "复制" }
            }
        }
    }
}

fn direct(s: &Session, entries: &Entries, network: Network, link: &ServerLink) -> Result<Html> {
    let text = link.to_string();
    let code = image(&text)?;
    Ok(html! {
        section.server-sheet {
            div.pair-heading {
                h2 { "扫描添加服务器" }
                div.networks role="group" aria-label="选择客户端所在网络" {
                    @for item in [Network::Public,Network::Lan] {
                        @if entries.uri(item).is_some() {
                            a aria-current=(if network==item{"page"}else{"false"})
                                href=(format!("/admin/connect?network={}",item.key())) { (item.label()) }
                        }
                    }
                }
            }
            div.connect-layout {
                (qr(&code,false))
                div.connect-info {
                    h3 { (link.address()) }
                    p { "在支持扫码的应用中添加服务器，或粘贴完整链接。确认地址后再登录。" }
                    (copy_value("server-link","完整链接",&text,"复制完整链接"))
                    p.mini-note { "通用码包含地址和指纹，不含账号或密码。只向需要接入的人分享。" }
                    details.legacy-pin {
                        summary { "旧版客户端分开填写" }
                        (copy_value("server-address","Route 地址",link.address(),"复制地址"))
                        (copy_value("server-pin","服务器指纹",link.fingerprint(),"复制服务器指纹"))
                    }
                }
            }
        }
        section.device-issue {
            h2 { "隐藏地址，签发设备专属码" }
            p { "先在客户端生成设备密钥，核对并粘贴它显示的公钥。只有这台设备能解开当前" (network.label()) "入口。请勿提交私钥。" }
            form action="/admin/connect/invite" method="post" {
                (csrf_input(&s.csrf))
                input type="hidden" name="revision" value=(entries.revision);
                input type="hidden" name="network" value=(network.key());
                label { "设备公钥"
                    input type="text" name="device_public" required pattern=r"[A-Za-z0-9_\-]{43}"
                        minlength="43" maxlength="43" spellcheck="false" autocomplete="off"
                        autocapitalize="none" placeholder="粘贴 43 位设备公钥";
                }
                label { "有效天数"
                    input type="number" name="days" value="30" min="1" max="365" required;
                }
                button.primary type="submit" { "生成专属码" }
            }
        }
    })
}
