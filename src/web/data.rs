// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::views::{csrf_input, login_form, shell};
use crate::{
    Shared,
    auth::Session,
    error::{Error, Result},
    manager::{
        Action, Manager, Record, backup,
        resources::{self, SettingValue},
        store,
    },
};
use axum::{
    Form, Router,
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use maud::{Html, html};
use reign_package::Kind;
use serde::Deserialize;
use std::collections::BTreeMap;

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/admin/data", get(home))
        .route("/admin/data/config", post(configure))
        .route("/admin/data/action", post(change))
}
#[derive(Default, Deserialize)]
struct Page {
    service: Option<String>,
    notice: Option<String>,
}
#[derive(Deserialize)]
struct Change {
    csrf: String,
    service: String,
    generation: u64,
    action: String,
    backup: Option<String>,
    confirm: Option<String>,
}

fn current(app: &Shared, id: &str, generation: u64) -> Result<Record> {
    app.managed
        .views()
        .remove(id)
        .filter(|v| v.task.is_none())
        .and_then(|v| v.record)
        .filter(|r| r.generation == generation)
        .ok_or_else(|| Error::bad("服务状态已变化，请刷新后重试。"))
}
async fn change(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Change>,
) -> Result<Redirect> {
    let admin = app.require(&headers, &form.csrf, true).await?;
    let record = current(&app, &form.service, form.generation)?;
    let id = &form.service;
    let action = match form.action.as_str() {
        "backup" => Action::Backup,
        "clear-cache" => Action::ClearCache,
        "restore" | "delete" => {
            if form.confirm.as_ref() != Some(id) {
                return Err(Error::bad("请输入完整服务 ID 确认操作。"));
            }
            let key = form.backup.ok_or_else(|| Error::bad("缺少备份标识。"))?;
            if form.action == "delete" {
                backup::delete(&app, admin, id.to_owned(), key).await?;
                return Ok(Redirect::to(&format!(
                    "/admin/data?service={id}&notice=deleted"
                )));
            }
            let b = backup::list(&app.db, id)
                .await?
                .into_iter()
                .find(|x| x.id == key && x.compatible(&record))
                .ok_or_else(|| Error::bad("备份不存在或与当前数据版本不兼容。"))?;
            Action::Restore(Box::new(b))
        }
        _ => return Err(Error::bad("未知数据操作。")),
    };
    Manager::schedule(
        &app,
        id.clone(),
        action,
        Some(admin),
        false,
        form.generation,
    )?;
    Ok(Redirect::to(&format!("/admin/data?service={id}")))
}
async fn configure(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(params): Form<Vec<(String, String)>>,
) -> Result<Redirect> {
    let bad = || Error::bad("请核对配置类型、范围和字段名称。");
    let mut fields = BTreeMap::new();
    for (k, v) in params {
        if fields.insert(k, v).is_some() {
            return Err(bad());
        }
    }
    let session = app
        .require(
            &headers,
            &fields.remove("csrf").ok_or_else(Error::forbidden)?,
            true,
        )
        .await?;
    let service = fields.remove("service").ok_or_else(bad)?;
    let generation = fields
        .remove("generation")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(bad)?;
    let r = current(&app, &service, generation)?;
    if fields.is_empty() || r.active.manifest.config.is_empty() || !r.installed {
        return Err(bad());
    }
    let settings = app.managed.key.updated(&r, fields).map_err(|_| bad())?;
    Manager::schedule(
        &app,
        service.clone(),
        Action::Configure(settings),
        Some(session),
        false,
        generation,
    )?;
    Ok(Redirect::to(&format!("/admin/data?service={service}")))
}

fn hidden(s: &Session, r: &Record) -> Html {
    html! {
        (csrf_input(&s.csrf))
        input type="hidden" name="service" value=(r.active.id());
        input type="hidden" name="generation" value=(r.generation);
    }
}
fn bytes(n: u64) -> String {
    for (scale, unit) in [(1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")] {
        if n >= scale {
            return format!("{:.1} {unit}", n as f64 / scale as f64);
        }
    }
    format!("{n} B")
}
fn settings(s: &Session, r: &Record) -> Html {
    let schema = &r.active.manifest.config;
    html! {
        section.block id="settings"{
            h2{"服务配置"}
            @if schema.is_empty(){p.empty{"此服务没有声明可编辑的配置。"}}
            @else{
                p{"保存时会校验字段并重新启动当前实例。启动失败会恢复原配置。"}
                form.settings method="post" action="/admin/data/config" autocomplete="off" {
                    (hidden(s,r))
                    @for(key,setting)in schema {
                        @let name=format!("value.{key}");
                        @let value=match r.settings.get(key){Some(SettingValue::Public(v))=>v,_=>&setting.default};
                        div.setting-row{
                            label for=(name){(setting.label) small{(key)}}
                            @match setting.kind{
                                Kind::Boolean=>select id=(name) name=(name){
                                    option selected[value.as_bool()==Some(true)] value="true"{"开启"}
                                    option selected[value.as_bool()!=Some(true)] value="false"{"关闭"}
                                },
                                Kind::Integer=>input id=(name) name=(name) type="number" min=[setting.min] max=[setting.max] value=(value.as_i64().unwrap_or_default()) required;,
                                Kind::Choice=>select id=(name) name=(name){
                                    @for v in &setting.choices{option value=(v) selected[value.as_str()==Some(v.as_str())]{(v)}}
                                },
                                Kind::Secret=>div{
                                    @let set=r.settings.contains_key(key);
                                    input id=(name) name=(name) type="password" maxlength="1024" autocomplete="new-password" placeholder=(if set{"已设置，留空保留原值"}else{"尚未设置"});
                                    @if set{label.check{input type="checkbox" name=(format!("clear.{key}")) value="yes";"清空密钥"}}
                                },
                                Kind::String=>input id=(name) name=(name) maxlength="1024" value=(value.as_str().unwrap_or_default());,
                            }
                        }
                    }
                    button.primary{ @if r.enabled{"保存并重启服务"}@else{"保存配置"} }
                }
            }
        }
    }
}
fn backup_controls(s: &Session, r: &Record, b: &backup::Backup, restore: bool) -> Html {
    let id = r.active.id();
    html! {
        details.confirm{
            summary{ @if restore{"恢复此备份"}@else{"删除备份"} }
            @if restore{p.warning{"恢复会断开服务连接、撤销该服务的授权并替换业务数据与配置。Reign 会先备份当前状态。"
                @if b.needs_migration(r) {"当前版本会在副本中重新迁移。"
                    @if !r.enabled{"服务会临时运行以完成迁移，验证后仍为停用。"}
                }
            }}
            @else{p.warning{"此操作会永久删除这份备份。"}}
            form method="post" action="/admin/data/action"{
                (hidden(s,r))
                input type="hidden" name="backup" value=(b.id);
                label{"输入 " code{(id)} " 确认" input name="confirm" required autocomplete="off";}
                button.danger name="action" value=(if restore{"restore"}else{"delete"}){@if restore{"确认恢复"}@else{"确认删除"}}
            }
        }
    }
}
async fn home(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(query): Query<Page>,
) -> Result<Response> {
    let Some(admin) = app.session(&headers).await? else {
        return Ok(login_form(&app, &headers, "/admin/data", None));
    };
    if !admin.user.admin {
        return Err(Error::forbidden());
    }
    let views = app.managed.views();
    let selected = if let Some(service) = &query.service {
        Some(
            views
                .get(service)
                .filter(|v| v.record.is_some())
                .ok_or_else(|| Error::bad("找不到该服务。"))?,
        )
    } else {
        views
            .values()
            .find(|v| v.record.as_ref().is_some_and(|r| r.installed))
            .or_else(|| views.values().find(|v| v.record.is_some()))
    };
    let Some(view) = selected else {
        return Ok(shell(&admin,"数据与配置",html!{section.block{h2{"尚无服务数据"}p{"安装服务后，在此查看数据库、文件、配置和恢复点。"}div.toolbox{a href="/admin/services"{"打开服务中心"}a href="/admin/storage"{"公共存储"}}}}).into_response());
    };
    let r = view.record.as_ref().unwrap();
    let m = &r.active.manifest;
    let id = r.active.id();
    let policy = m.file_policy();
    let backups = backup::list(&app.db, id).await?;
    let rec = r.clone();
    let root = app.managed.root.clone();
    let stored = if let Some(binding) = crate::objects::Binding::new(r) {
        Some(app.objects.usage(&binding).await?)
    } else {
        None
    };
    let postgres = crate::postgres::size(&app.db, r).await?;
    let original = stored.as_ref().map_or(0, |n| n.bytes);
    let sizes = if view.task.is_none() {
        tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let path = store::data_path(&root, &rec)?;
            let cache = resources::cache(&root, rec.active.id())?;
            let mut size = store::measure(&path)?;
            size.database = postgres;
            size.files = original;
            let temp = if cache.try_exists()? {
                store::measure(&cache)?.total()
            } else {
                0
            };
            Ok((size, temp))
        })
        .await?
        .ok()
    } else {
        None
    };
    let backup_size = backups
        .iter()
        .fold(0u64, |n, b| n.saturating_add(b.size as u64));
    Ok(shell(&admin,"数据与配置",html!{
        script defer src="/resources.js"{}
        div.pick-service {
            form method="get" action="/admin/data" {
                label for="service-picker"{"服务"}
                select name="service" id="service-picker"{
                    @for (name,v)in &views{
                        @if let Some(row)=&v.record{
                            option selected[name==id] value=(name){(row.active.manifest.name) " · " (name) @if !row.installed{"（已卸载）"}}
                        }
                    }
                }
                button {"查看"}
            }
            a href=(format!("/admin/logs?service={id}")){"查看日志"}
            a href=(format!("/admin/audit?service={id}")){"查看审计"}
            a href="/admin/storage"{"公共存储"}
        }
        @if query.notice.as_deref()==Some("deleted"){p.notice{"已删除指定备份。"}}
        @if let Some(msg)=&view.error{p.warning{(msg)}}
        @if let Some(task)=&view.task{p.notice id="data-refresh" role="status"{(task)"，完成后此页会自动刷新。"}}
        section.block{
            div.data-heading{
                h2{(m.name)" " (m.release)}
                @if view.online{span.enabled{"运行中"}}@else if !r.installed{span.inactive{"卸载后保留的数据"}}@else{span.inactive{"未运行"}}
            }
            @if let Some((usage,temp))=sizes{
                @let total=usage.total().saturating_add(temp);
                p{"数据格式 " (m.data_version) " · 合计 " (bytes(total)) "，不含备份与日志。蓝线表示各项占比。"}
                @if let Some(objects)=&stored{
                    p{"S3 逻辑大小 " (bytes(objects.bytes)) " · 实际存储 " (bytes(objects.stored_bytes))
                        " · 自动压缩节省 " (bytes(objects.bytes.saturating_sub(objects.stored_bytes)))}
                }
                @if m.manifest_version<3{p.warning{"旧服务已停用，正在等待同发布者的 v3 迁移包。"}}
                div.usage{
                    @for (name,size,limit) in [
                        ("数据库",usage.database,None),("文件",usage.files,policy.max_size_mb),
                        ("缓存",temp,policy.cache.then(||policy.cache_max_mb.unwrap_or(256))),("其他",usage.other,None)
                    ]{
                        div {
                            small{(name)}
                            strong{(bytes(size))}
                            meter min="0" max=(total.max(1)) value=(size) aria-label=(name){}
                            @if let Some(mb)=limit{small{"限额 " (mb) " MiB"}}
                            @else if name=="数据库" { @if m.manifest_version<3{small{"旧数据待迁移"}}@else if let Some(v)=m.schema(){small{"PostgreSQL · 结构 " (v)}}}
                            @else if name=="文件" && policy.files {small{"未设限额"}}
                        }
                    }
                }
            }@else if view.task.is_none(){p.warning{"暂时无法读取目录大小，请检查数据卷。"}}
            @if policy.cache&&r.installed&&view.task.is_none(){
                @if r.enabled{small{"停用服务后可以清理缓存。"}}
                @else{form method="post" action="/admin/data/action"{(hidden(&admin,r))button name="action" value="clear-cache"{"清理缓存"}}}
            }
        }
        section.block id="backups"{
            div.data-heading{
                h2{"备份与恢复"}
                @if r.installed&&view.task.is_none(){
                    form method="post" action="/admin/data/action"{(hidden(&admin,r))button.primary name="action" value="backup"{"立即备份"}}
                }
            }
            p{(backups.len()) " 份 · 逻辑大小 " (bytes(backup_size)) "。手动备份会短暂停止此服务，复制数据库、文件及配置。请另做卷外备份。"}
            @if backups.is_empty(){p.empty{"尚无恢复点。"}}
            @for b in &backups{
                div.row.backup{
                    div.grow{
                        strong{(b.at)" UTC"}
                        small{(match b.reason.as_str(){"damaged"=>"恢复前损坏数据","before-restore"=>"恢复前","before-migration"=>"迁移前",_=>"手动"}) " · " (b.release) " · " (bytes(b.size as u64)) " · 数据格式 " (b.data_version)
                            @if let Some(schema)=b.schema{" · 结构 " (schema)}
                            @if b.compatible(r)&&b.needs_migration(r){" · 恢复时迁移"}}
                        details.event-digest{summary{"SHA-256 " (b.digest.get(..12).unwrap_or_default()) "…"}code{(b.digest)}}
                    }
                    @if view.task.is_none(){
                        @if b.compatible(r){(backup_controls(&admin,r,b,true))}
                        @else if b.reason=="damaged"{small.warning{"仅留存，无法直接恢复"}}@else{small{"需要匹配的服务与数据版本"}}
                        (backup_controls(&admin,r,b,false))
                    }
                }
            }
        }
        @if r.installed &&view.task.is_none(){(settings(&admin,r))}
    }).into_response())
}
