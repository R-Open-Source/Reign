use super::views::{csrf_input, login_form, shell};
use crate::{
    App, Shared,
    auth::Session,
    error::{Error, Result},
    manager::{Action, Manager, View, catalog, github},
};
use axum::{
    Form, Json, Router,
    body::to_bytes,
    extract::{Query, Request, State},
    http::{HeaderMap, header::CONTENT_TYPE},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use maud::{Html, html};
use reign_package::{Description, Entry};
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/admin/services", get(home))
        .route("/admin/services/refresh", post(refresh))
        .route("/admin/services/upload", post(upload))
        .route("/admin/services/download", post(download))
        .route("/admin/services/action", post(change))
        .route(
            "/services.js",
            get(async || {
                (
                    [(CONTENT_TYPE, "text/javascript; charset=utf-8")],
                    include_str!("services.js"),
                )
            }),
        )
}
#[derive(Deserialize)]
struct Page {
    preview: Option<String>,
    notice: Option<String>,
}
#[derive(Deserialize)]
struct Change {
    csrf: String,
    service: String,
    generation: u64,
    action: String,
    ticket: Option<String>,
}
#[derive(Deserialize)]
struct Download {
    csrf: String,
    digest: String,
}

async fn refresh(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<super::Action>,
) -> Result<Redirect> {
    let admin = app.require(&headers, &form.csrf, true).await?;
    if app.cfg.github_catalog {
        let started = github::schedule(&app, true);
        return Ok(Redirect::to(if started {
            "/admin/services"
        } else {
            "/admin/services?notice=cooldown"
        }));
    }
    catalog::refresh(&app, admin).await?;
    Ok(Redirect::to("/admin/services?notice=refreshed"))
}
async fn upload(State(app): State<Shared>, request: Request) -> Result<Json<serde_json::Value>> {
    let headers = request.headers();
    let csrf = headers
        .get("x-reign-csrf")
        .and_then(|s| s.to_str().ok())
        .ok_or_else(Error::forbidden)?;
    let admin = app.require(headers, csrf, true).await?;
    let _permit = app
        .managed
        .transfer
        .try_acquire()
        .map_err(|_| Error::bad("正在处理其他服务包，请稍后重试。"))?;
    let bytes = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        to_bytes(request.into_body(), reign_package::MAX_PACKAGE),
    )
    .await
    .map_err(|_| Error::bad("上传超时，请重试。"))?
    .map_err(|_| Error::bad("文件超过 96 MiB 或上传中断。"))?;
    let ticket = catalog::stage(&app, &admin, bytes.to_vec(), None).await?;
    Ok(Json(json!({"preview":ticket})))
}
async fn download(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Download>,
) -> Result<Redirect> {
    let admin = app.require(&headers, &form.csrf, true).await?;
    let ticket = catalog::download(&app, &admin, &form.digest).await?;
    Ok(Redirect::to(&format!("/admin/services?preview={ticket}")))
}
async fn change(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Change>,
) -> Result<Redirect> {
    let admin = app.require(&headers, &form.csrf, true).await?;
    let action = match form.action.as_str() {
        "install" | "idle" | "discard" => {
            let ticket = form.ticket.as_deref().ok_or_else(Error::forbidden)?;
            let staged = app.managed.preview(&admin, ticket, false).await?;
            if staged.info.id() != form.service {
                return Err(Error::forbidden());
            }
            if form.action == "discard" {
                let v = app.managed.preview(&admin, ticket, true).await?;
                let _ = std::fs::remove_file(v.path);
                return Ok(Redirect::to("/admin/services"));
            }
            Action::Install(Box::new(staged))
        }
        "cancel" => {
            app.managed.cancel_wait(&form.service, form.generation)?;
            return Ok(Redirect::to("/admin/services"));
        }
        "start" => Action::Start,
        "stop" => Action::Stop,
        "uninstall" => Action::Uninstall,
        "rollback" => Action::Rollback,
        _ => return Err(Error::bad("不支持的服务操作。")),
    };
    // Consume the authenticated preview while holding the same lock used by
    // expiration and discard. A concurrent request must never take its file.
    let mut staged = app.managed.staged.lock().await;
    let ticket = match &action {
        Action::Install(_) => {
            let ticket = form.ticket.as_deref().ok_or_else(Error::forbidden)?;
            if !staged
                .get(ticket)
                .is_some_and(|s| s.owner == admin.hash && s.expires > std::time::Instant::now())
            {
                return Err(Error::bad("服务包预览已过期。"));
            }
            Some(ticket)
        }
        _ => None,
    };
    Manager::schedule(
        &app,
        form.service,
        action,
        Some(admin),
        form.action == "idle",
        form.generation,
    )?;
    if let Some(ticket) = ticket {
        staged.remove(ticket);
    }
    Ok(Redirect::to("/admin/services"))
}

struct Event {
    actor: String,
    id: String,
    action: String,
    result: String,
    at: String,
    digest: String,
    elapsed_ms: i64,
}
async fn home(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(q): Query<Page>,
) -> Result<Response> {
    let Some(admin) = app.session(&headers).await? else {
        return Ok(login_form(&app, &headers, "/admin/services", None));
    };
    if !admin.user.admin {
        return Err(Error::forbidden());
    }
    let views = app.managed.views();
    if let Some(ticket) = q.preview {
        let candidate = app.managed.preview(&admin, &ticket, false).await?;
        let old = views.get(candidate.info.id());
        return Ok(review(&admin, &candidate.info, old, &ticket).into_response());
    }
    let rows=sqlx::query("SELECT actor,service_id,action,result,to_char(to_timestamp(created) AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS'),package_digest,elapsed_ms
         FROM service_events ORDER BY id DESC LIMIT 15").fetch_all(&app.db.pool).await?;
    let events = rows
        .iter()
        .map(|r| {
            use sqlx::Row;
            Ok(Event {
                actor: r.try_get(0)?,
                id: r.try_get(1)?,
                action: r.try_get(2)?,
                result: r.try_get(3)?,
                at: r.try_get(4)?,
                digest: r.try_get(5)?,
                elapsed_ms: r.try_get(6)?,
            })
        })
        .collect::<sqlx::Result<Vec<_>>>()?;
    let catalog = app.managed.catalog.read().unwrap().clone();
    let mut releases = BTreeMap::<String, Entry>::new();
    if let Some(list) = catalog.filter(|c| app.cfg.catalog_url.is_some() && catalog::current(c)) {
        for e in list.releases {
            if e.platform == reign_package::platform()
                && releases
                    .get(&e.id)
                    .is_none_or(|old| old.release < e.release)
            {
                releases.insert(e.id.clone(), e);
            }
        }
    }
    let status = dashboard(&app, &admin, &views, releases, events, q.notice.as_deref());
    Ok(status.into_response())
}

fn fields(s: &Session, id: &str, generation: u64) -> Html {
    html! {
        (csrf_input(&s.csrf))
        input type="hidden" name="service" value=(id);
        input type="hidden" name="generation" value=(generation);
    }
}
fn review(s: &Session, d: &Description, old: Option<&View>, ticket: &str) -> Html {
    let record = old.and_then(|view| view.record.as_ref());
    let active = record.filter(|r| r.enabled).is_some();
    let m = &d.manifest;
    shell(
        s,
        "确认服务包",
        html! {
            p.notice{"发布签名已验证。请核对下列版本和权限。"}
            section.block{
                h2{(m.name)}
                div.row{div.grow{
                    strong{
                        @if let Some(r)=record.filter(|r|r.installed){(r.active.manifest.release)" → "}
                        (m.release)
                    }
                    small{(d.platform)" · "(d.package_bytes.div_ceil(1024))" KiB · Route / "(m.route_major)" · 接口 v"(m.api_major)}
                    small{"最低 Reign 版本 "(m.min_reign)" · 数据格式 "(m.data_version)}
                }}
                h3{"服务资源"}
                @if m.manifest_version==3{
                    @let policy=m.file_policy();
                    @let logs=m.logging.unwrap_or_default();
                    p{"PostgreSQL " @if let Some(v)=m.schema(){"结构版本 " (v)}@else{"未启用"}
                       " · S3 文件存储 " @if policy.files{
                           @if let Some(mb)=policy.max_size_mb{(mb)" MiB"}@else{"不限额"}
                       }@else{"未启用"}
                       " · 缓存 " @if policy.cache{(policy.cache_max_mb.unwrap_or(256))" MiB"}@else{"未启用"} }
                    @if m.database.as_ref().is_some_and(|d|!d.backup_before_migration){
                        p.warning{"此包关闭了自动迁移前备份，请先手动备份。"}
                    }
                    p{"日志 " (logs.level.as_str()) " · " (logs.retention_days) " 天 · " (logs.max_size_mb) " MiB"}
                    p{"配置 " (m.config.len()) " 项 · 业务审计 " @if m.audit.as_ref().is_some_and(|a|a.enabled){"启用"}@else{"未启用"}}
                }@else{p{"旧版服务使用独立数据目录。"}}
                h3{"应用可以申请的权限"}
                ul.permissions{
                    @for cap in &m.capabilities{li{(cap.label)" "code{(d.id())":"(cap.id)}}}
                }
                @for c in &d.clients{
                    h3{(c.name)" · "code{(c.id)}}
                    p{(c.scopes.join(" "))}
                    @if c.native_login{p{"支持内置 Route 登录"}}
                    @if c.device_flow{p{"支持设备码登录"}}
                    @for uri in &c.redirect_uris{p{"回调地址 "code{(uri)}}}
                }
                @if m.operations.iter().any(|op| op.udp_source) {
                    p.warning{"此服务申请读取以下操作的 QUIC 来源 IP 和 UDP 端口。"}
                    @for op in m.operations.iter().filter(|op| op.udp_source) { code{(op.name)} }
                }
                details.manifest{
                    summary{"核对摘要和操作（"(m.operations.len())"）"}
                    p{"发布公钥 "code{(d.publisher)}}
                    p{"包 SHA-256 "code{(d.digest)}}
                    @for op in &m.operations{div.endpoint{code{(op.name)}small{(op.mode)" · "(op.protection)" · "(op.scope)}}}
                }
            }
            section.block{
                p{"原生服务与 Reign 共享容器的资源和文件访问边界。仅安装你信任的发布者提供的软件。"}
                @if active{p{"当前有 "(old.map_or(0,|v|v.active))" 条调用。立即更新会断开该服务的连接。权限变更后需要重新登录。"}}
                @if record.is_some_and(|r|!m.can_rollback_to(&r.active.manifest)){p.warning{"本次将迁移数据。正式切换后不允许直接降级。"}}
                form.toolbox method="post" action="/admin/services/action"{
                    (fields(s,d.id(),record.map_or(0,|r|r.generation)))
                    input type="hidden" name="ticket" value=(ticket);
                    @if active{button.primary name="action" value="idle"{"等待空闲后更新"}}
                    button.primary[!active] name="action" value="install"{@if active{"立即更新"}@else{"批准并安装"}}
                    button name="action" value="discard"{"取消"}
                }
            }
        },
    )
}
fn fetch_button(
    app: &App,
    s: &Session,
    e: &Entry,
    item: Option<&github::Item>,
    label: &str,
) -> Html {
    if let Some(item) = item
        && let Err(reason) = app.managed.validate(app, &item.info)
    {
        if item.info.manifest.file_policy().files && app.objects.storage().is_none() {
            return html! {
                div.storage-required {
                    span.inactive{"需要 S3 文件存储"}
                    a.button href="/admin/storage"{"配置存储"}
                }
            };
        }
        return html! {span.inactive{(reason)}};
    }
    html! {
        form method="post" action="/admin/services/download"{
            (csrf_input(&s.csrf))
            input type="hidden" name="digest" value=(e.sha256);
            button.primary type="submit"{(label)}
        }
    }
}
fn dashboard(
    app: &App,
    s: &Session,
    views: &BTreeMap<String, View>,
    mut releases: BTreeMap<String, Entry>,
    events: Vec<Event>,
    notice: Option<&str>,
) -> Html {
    let count = views
        .values()
        .filter(|v| v.record.as_ref().is_some_and(|r| r.installed))
        .count();
    let busy = views.values().any(|v| v.task.is_some());
    let github = app
        .cfg
        .github_catalog
        .then(|| app.managed.github.snapshot());
    if let Some(gh) = &github {
        releases.extend(gh.items.iter().map(|(id, item)| (id.clone(), item.entry())));
    }
    let item = |id: &str| github.as_ref().and_then(|gh| gh.items.get(id));
    shell(
        s,
        "服务中心",
        html! {
            script defer src="/services.js"{}
            @if notice==Some("refreshed")&&app.cfg.catalog_url.is_some(){p.notice role="status"{"服务目录已验证并更新。"}}
            @if notice==Some("cooldown")&&github.is_some(){p.notice role="status"{"刚刚已请求检查，手动检查间隔为 15 分钟。"}}
            div.svcbar{
                p.grow{strong{"Reign " (env!("CARGO_PKG_VERSION"))} " · " (reign_package::platform())}
                a.button href="/admin/storage" {"公共存储"}
                @if github.is_some() || app.cfg.catalog_url.is_some(){
                    form method="post" action="/admin/services/refresh"{(csrf_input(&s.csrf))button disabled[github.as_ref().is_some_and(|g| g.checking)]{"检查更新"}}
                }
                @if !app.cfg.publishers.is_empty(){
                    form id="offline" {
                        (csrf_input(&s.csrf))
                        input type="file" id="bundle" accept=".reign" hidden;
                        button type="button" id="select-package"{"导入签名包"}
                    }
                }
            }
            @if let Some(gh)=&github{
                div.directory-status role="status" {
                    strong{"GitHub · R-Open-Source"}
                    @if gh.checking || gh.checked.is_none() {
                        span.pending id="catalog-refresh"{"正在检查版本并验证签名…"}
                    }@else if let Some(t)=gh.checked.and_then(|t|chrono::DateTime::from_timestamp(t,0)){
                        span{"上次检查 "(t.format("%Y-%m-%d %H:%M UTC"))}
                    }
                    span{"每 6 小时检查 · 安装和更新需确认"}
                }
                @if !gh.errors.is_empty(){
                    div.warning role="status" {
                        @for (repo, reason) in &gh.errors{ div{(repo)" · "(reason)} }
                        "可继续使用 7 天内已验证的缓存。稍后将自动重试。"
                    }
                }
            }@else if app.cfg.publishers.is_empty(){
                p.warning{"尚未配置信任的发布公钥。请在部署环境设置 REIGN_PUBLISHERS 后再安装原生服务。"}
            }
            p id="progress" role="status" {}
            section.block{
                h2{"已安装（"(count)"）"}
                @if count==0&&!busy{p.empty{"尚未安装独立服务。" @if github.is_some()||app.cfg.catalog_url.is_some(){"可从下方选择服务并核对权限。"}}}
                @for (id,v) in views{
                    @if let Some(r)=v.record.as_ref().filter(|r|r.installed){
                        @let m=&r.active.manifest;
                        @let latest=releases.remove(id);
                        div.row.service{
                            div.grow{
                                strong{(m.name)" " (m.release)}
                                small{(id)" · "(v.active)" 条调用 · 数据格式 "(m.data_version)}
                                small.service-links{
                                    a href=(format!("/admin/data?service={id}")){"数据与配置"}
                                    a href=(format!("/admin/logs?service={id}")){"日志"}
                                    a href=(format!("/admin/audit?service={id}")){"审计"}
                                    @if let Some(p)=item(id) {
                                        a href=(p.releases_url()) target="_blank" rel="noreferrer noopener" {"发布记录"}
                                    }
                                }
                                @if let Some(error)=&v.error{p.inactive{(error)}}
                            }
                            @if let Some(task)=&v.task{
                                span.pending{(task)}
                                @if v.waiting{form method="post" action="/admin/services/action"{(fields(s,id,r.generation))button name="action" value="cancel"{"取消等待"}}}
                            }@else{
                                @if v.online {span.enabled{"运行中"}}@else if !r.enabled{span.inactive{"已停用"}}@else{span.inactive{"未就绪"}}
                                @if let Some(update)=latest.filter(|e|e.release>m.release && e.release>=r.highest){
                                    (fetch_button(app,s,&update,item(id),&format!("更新至 {}",update.release)))
                                }
                                details.control{
                                    summary{"管理"}
                                    form.stack method="post" action="/admin/services/action"{
                                        (fields(s,id,r.generation))
                                        @if r.enabled{button name="action" value="stop"{"停用并断开连接"}}
                                        @if !v.online{button name="action" value="start"{"启动"}}
                                        @if let Some(old)=r.previous.as_ref().filter(|old|m.can_rollback_to(&old.manifest)){
                                            button name="action" value="rollback"{"回滚到 "(old.manifest.release)}
                                        }
                                        @if !r.enabled{button.danger name="action" value="uninstall"{"卸载并保留数据"}}
                                        @for c in &r.active.clients{small{"客户端 " code{(c.id)}}}
                                        @for op in &m.operations{small{code{(op.name)} " · "(op.scope) @if op.udp_source{" · 可读取 QUIC 来源 IP 和 UDP 端口"}}}
                                    }
                                }
                            }
                        }
                    }@else if let Some(task)=&v.task{div.row{strong{(id)} span.pending{(task)}}}
                    @else if let Some(msg)=&v.error{p.inactive{(id)" · "(msg)}}
                }
                @if busy{small id="task-refresh"{"正在处理，页面会自动刷新。"}}
            }
            section.block{
                h2{"可安装服务"}
                @if releases.is_empty(){
                    p.empty{
                        @if let Some(gh)=&github{
                            @if gh.checking || gh.checked.is_none(){"正在获取当前平台的服务包…"}
                            @else if !gh.errors.is_empty(){"暂时没有其他已验证的服务包。"}
                            @else{"当前平台没有其他可安装的服务。"}
                        }@else if app.cfg.catalog_url.is_none(){
                            "在线目录已关闭。" @if !app.cfg.publishers.is_empty(){"可从本机导入签名包。"}
                        }
                        @else{"没有其他可用服务。点击「检查更新」同步目录。"}
                    }
                }
                @for release in releases.values(){
                    @let package=item(&release.id);
                    div.row.service data-service=(release.id){
                        div.grow{
                            strong{(release.name)}
                            small{(release.release)" · "(release.length.div_ceil(1024))" KiB"
                                @if let Some(p)=package {
                                    " · " span.enabled{"签名已验证"} " · "
                                    a href=(p.releases_url()) target="_blank" rel="noreferrer noopener" {"发布记录"}
                                }
                            }
                            @if let Some(p)=package{
                                @let m=&p.info.manifest;
                                small{"需要 Reign ≥ "(m.min_reign)
                                    @if m.schema().is_some(){" · PostgreSQL"}
                                    @if m.file_policy().files{" · S3"}
                                }
                            }
                        }
                        (fetch_button(app,s,release,package,"查看安装"))
                    }
                }
            }
            section.block{
                h2{"操作记录"}
                @if events.is_empty(){p.empty{"还没有安装或更新记录。"}}
                @for event in events{
                    div.row.event{
                        div.grow{
                            strong{(event.id)" · "(event.action)}
                            small{(event.actor)" · "(event.at)" UTC · "(event.elapsed_ms)" ms"}
                            details.event-digest{summary{"SHA-256 " (event.digest.get(..12).unwrap_or_default()) "…"}code{(event.digest)}}
                        }
                        span{(event.result)}
                    }
                }
            }
        },
    )
}
