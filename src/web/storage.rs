// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::views::{csrf_input, login_form, shell};
use crate::{
    Shared,
    auth::Session,
    error::{Error, Result},
    objects::{
        Objects,
        storage::{External, Selection, allow_http, builtin_available},
    },
};
use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use maud::{Html, html};
use serde::Deserialize;

#[derive(Deserialize, Default)]
pub(super) struct Page {
    welcome: Option<u8>,
    saved: Option<u8>,
    checked: Option<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Change {
    csrf: String,
    action: String,
    welcome: Option<u8>,
    endpoint: Option<String>,
    bucket: Option<String>,
    region: Option<String>,
    access: Option<String>,
    secret: Option<String>,
}

pub(super) async fn home(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<Page>,
) -> Result<Response> {
    let Some(admin) = app.session(&headers).await? else {
        return Ok(login_form(&app, &headers, "/admin/storage", None));
    };
    if !admin.user.admin {
        return Err(Error::forbidden());
    }
    render(&app, &admin, query, false, None).await
}

pub(super) async fn configure(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Change>,
) -> Result<Response> {
    let admin = app.require(&headers, &form.csrf, true).await?;
    let welcome = form.welcome == Some(1);
    let external = form.action == "external";
    if !external
        && [
            &form.endpoint,
            &form.bucket,
            &form.region,
            &form.access,
            &form.secret,
        ]
        .iter()
        .any(|v| v.is_some())
    {
        return Err(Error::bad("请核对存储方式。"));
    }
    let field = |v: Option<String>| {
        v.filter(|s| !s.trim().is_empty())
            .ok_or(Error::bad("请完整填写 S3 连接参数。"))
    };
    let selection = match form.action.as_str() {
        "check" => None,
        "builtin" if builtin_available() => Some(Selection::Builtin),
        "external" => Some(Selection::External(External {
            endpoint: field(form.endpoint)?.trim().to_owned(),
            bucket: field(form.bucket)?.trim().to_owned(),
            region: field(form.region)?.trim().to_owned(),
            access: field(form.access)?.trim().to_owned(),
            secret: field(form.secret)?,
        })),
        _ => return Err(Error::bad("该存储方式不可用。")),
    };
    if !app
        .limits
        .allow(format!("storage:{}", admin.user.id), 10, 60)
    {
        return Err(Error::Page(
            StatusCode::TOO_MANY_REQUESTS,
            "请稍后再检查存储。",
        ));
    }
    if let Err(reason) = Objects::configure(&app, &admin, selection).await? {
        let query = Page {
            welcome: form.welcome,
            ..Page::default()
        };
        return render(&app, &admin, query, external, Some(reason)).await;
    }
    Ok(Redirect::to(if welcome {
        "/admin/connect?welcome=1"
    } else if form.action == "check" {
        "/admin/storage?checked=1"
    } else {
        "/admin/storage?saved=1"
    })
    .into_response())
}

fn icon(database: bool) -> Html {
    html! {
        span.storage-icon aria-hidden="true" {
            svg viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round" stroke-linecap="round"{
                @if database {
                    ellipse cx="12" cy="5.5" rx="8" ry="3" {}
                    path d="M4 5.5v13c0 4 16 4 16 0v-13M4 12c0 4 16 4 16 0"{}
                } @else {
                    path d="M3 7l9-4.5L21 7v10l-9 4.5L3 17zM3 7l9 4.5L21 7m-9 4.5v10M7.5 4.8l9 4.5"{}
                }
            }
        }
    }
}

fn fields(admin: &Session, welcome: bool, action: &str) -> Html {
    html! {
        (csrf_input(&admin.csrf))
        input type="hidden" name="action" value=(action);
        @if welcome {input type="hidden" name="welcome" value="1";}
    }
}

fn choices(admin: &Session, welcome: bool, external: bool) -> Html {
    let local = builtin_available();
    let label = if welcome {
        "验证并继续"
    } else {
        "验证并启用"
    };
    html! {
        div.store-choice role="group" aria-label="选择文件存储方式" {
            @if local {
                input type="radio" class="store-radio" id="use-builtin" name="provider" checked[!external];
                label for="use-builtin" {"内置 RustFS"}
            }
            input type="radio" class="store-radio" id="use-external" name="provider" checked[external||!local];
            label for="use-external" {"外部 S3"}
            @if local {
                form.builtin-store.store-panel method="post" action="/admin/storage"{
                    (fields(admin,welcome,"builtin"))
                    p{"使用本机磁盘上的私有存储桶 "code{"reign-private"}"。部署时已创建访问凭据，只有 Reign 需要访问这个桶。"}
                    p{"数据保存在 Docker 主机的存储目录，客户端仍通过 Route 同步。"}
                    button.primary{(label)}
                }
            }
            form.external-store.store-panel method="post" action="/admin/storage" autocomplete="off" {
                (fields(admin,welcome,"external"))
                p{"连接已创建的私有桶。支持 S3、MinIO 和 RustFS。请使用该桶专用的访问密钥。"}
                @if !local {
                    details{
                        summary{"如何使用内置 RustFS？"}
                        p{"在部署端启用 "code{"compose.rustfs.yaml"}"，挂载数据目录后重建 Reign，再回到此页。"}
                    }
                }
                label{"服务端点" input type="url" name="endpoint" required maxlength="2048" placeholder="https://s3.example.com" spellcheck="false" autocapitalize="none";}
                @if allow_http(){small{"当前部署允许在隔离网络中使用 HTTP。"}}@else{small{"使用 HTTPS 根地址，桶名请单独填写。"}}
                div.store-pair {
                    label{"存储桶" input name="bucket" required minlength="3" maxlength="63" placeholder="reign-private" spellcheck="false" autocapitalize="none";}
                    label{"区域" input name="region" required maxlength="64" value="us-east-1" spellcheck="false" autocapitalize="none";}
                }
                div.store-pair {
                    label{"访问密钥 ID" input name="access" autocomplete="off" required maxlength="256" spellcheck="false" autocapitalize="none";}
                    label{"秘密访问密钥" input name="secret" type="password" autocomplete="new-password" required maxlength="4096";}
                }
                small{"连接信息经加密后保存，密钥不会在页面回显。"}
                button.primary{(label)}
            }
        }
    }
}

async fn render(
    app: &Shared,
    admin: &Session,
    query: Page,
    external: bool,
    error: Option<&str>,
) -> Result<Response> {
    let welcome = query.welcome == Some(1);
    let info = app.objects.storage();
    let (version,tls):(String,Option<String>)=sqlx::query_as(
        "SELECT current_setting('server_version'),(SELECT version FROM pg_stat_ssl WHERE pid=pg_backend_pid())")
        .fetch_one(&app.db.pool).await?;
    let version = version.split_whitespace().next().unwrap_or_default();
    let title = if welcome {
        "设置公共存储"
    } else {
        "公共存储"
    };
    let screen = shell(
        admin,
        title,
        html! {
            @if welcome {
                ol.setup-progress aria-label="初始化进度" {
                    li.done{"1　管理员账号"} li.current aria-current="step"{"2　公共存储"} li{"3　连接客户端"}
                }
            }
            @if let Some(message)=error { p.warning role="alert"{(message)} }
            @else if query.saved==Some(1) && info.is_some_and(|s| !s.from_deployment && s.verified_recently()) { p.notice role="status"{"已验证并启用文件存储。现在可以安装需要 S3 的服务。"} }
            @else if query.checked==Some(1) && info.is_some_and(|s| s.verified_recently()) { p.notice role="status"{"写入、回读和删除测试均已通过。"} }
            section.block.storage-block {
                div.storage-heading {
                    (icon(true))
                    div.grow{
                        h2{"PostgreSQL "(version)}
                        p{
                            @if std::env::var("REIGN_BUNDLED_POSTGRES").as_deref()==Ok("1"){"配套数据库 · "}
                            "账号与业务数据"
                            @if let Some(tls)=tls{" · "(tls)}
                        }
                    }
                    span.enabled{"已连接"}
                }
            }
            section.block.storage-block {
                div.storage-heading {
                    (icon(false))
                    div.grow {
                        h2{ @if let Some(s)=info {@if s.builtin {"内置 RustFS"}@else{"外部 S3"}}@else{"文件存储"} }
                        p{"用于书籍原件等大文件 · 自动压缩"}
                    }
                    @if info.is_some() {span.enabled{"已配置"}}@else{span.inactive{"未配置"}}
                }
                @if let Some(s)=info {
                    dl.storage-facts {
                        div {dt{"存储桶"} dd{code{(s.bucket)}}}
                        div {dt{"区域"} dd{(s.region)}}
                        div {dt{"配置来源"} dd{@if s.from_deployment{"部署配置"}@else{"管理平台"}}}
                        @if !s.builtin {div.full{dt{"服务端点"} dd{code{(s.endpoint)}}}}
                    }
                    form.store-actions method="post" action="/admin/storage" {
                        (fields(admin,welcome,"check"))
                        button.primary{ @if welcome {"验证并继续"}@else{"检测读写"} }
                        small{"检查会写入临时对象，回读后立即删除。"}
                    }
                    p.store-note{"切换到其他存储桶前，请备份并迁移原有文件。"}
                } @else {
                    (choices(admin,welcome,external))
                    p.store-note{"验证通过后，所有需要文件存储的组件共用这一配置，文件按服务隔离。启用后更换存储桶需要迁移数据。"}
                }
            }
            div.store-footer {
                @if welcome {
                    a.button href="/admin/connect?welcome=1"{@if info.is_some() {"继续设置客户端"}@else{"稍后配置"}}
                } @else {
                    a.button href="/admin/services"{"返回服务中心"}
                }
            }
        },
    );
    Ok((
        if error.is_some() {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::OK
        },
        screen,
    )
        .into_response())
}
