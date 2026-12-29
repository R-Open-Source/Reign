// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Read-only history with bounded, keyset-paged downloads. Audit data lives in
//! the core transaction store. Service output is always treated as plain text.
use super::views::{csrf_input, login_form, shell};
use crate::{
    Shared,
    auth::Session,
    error::{Error, Result},
    manager::View,
};
use axum::{
    Form, Router,
    extract::{Query, State},
    http::{
        HeaderMap, Uri,
        header::{CONTENT_DISPOSITION, CONTENT_TYPE},
    },
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use maud::{Html, html};
use reign_package::{Level, Logging};
use rusqlite::{params, params_from_iter, types::Value};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::atomic::Ordering};

const PAGE: usize = 50;
const MAX_EXPORT: usize = 500;
const LOGS: &str = "/admin/logs";
const AUDIT: &str = "/admin/audit";
pub fn router() -> Router<Shared> {
    Router::new()
        .route(LOGS, get(history))
        .route("/admin/logs/download", get(history))
        .route("/admin/logs/diagnostic", get(history))
        .route(AUDIT, get(history))
        .route("/admin/audit/download", get(history))
        .route("/admin/logs/policy", post(change_policy))
}

#[derive(Default, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
struct Filters {
    service: String,
    level: String,
    q: String,
    request: String,
    from: String,
    to: String,
    before: Option<i64>,
    saved: bool,
}
fn minute(s: &str) -> Result<Option<i64>> {
    if s.is_empty() {
        return Ok(None);
    }
    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M")
        .map(|t| Some(t.and_utc().timestamp()))
        .map_err(|_| Error::bad("请输入有效的 UTC 时间。"))
}
impl Filters {
    fn link(&self, path: &str, before: Option<i64>) -> String {
        let mut fields = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in [
            ("service", &self.service),
            ("level", &self.level),
            ("q", &self.q),
            ("request", &self.request),
            ("from", &self.from),
            ("to", &self.to),
        ] {
            if !v.is_empty() {
                fields.append_pair(k, v);
            }
        }
        if let Some(id) = before {
            fields.append_pair("before", &id.to_string());
        }
        let query = fields.finish();
        if query.is_empty() {
            path.into()
        } else {
            format!("{path}?{query}")
        }
    }
    fn sql(&self, audit: bool, limit: usize) -> Result<(String, Vec<Value>)> {
        let bad = || Error::bad("请核对服务、级别、时间范围和查询条件。");
        let (from, to) = (minute(&self.from)?, minute(&self.to)?);
        if from.zip(to).is_some_and(|(a, b)| a > b)
            || self.before.is_some_and(|i| i <= 0)
            || (!self.service.is_empty() && !reign_package::valid_id(&self.service))
            || self.q.len() > 256
            || self.q.chars().any(char::is_control)
            || self.request.len() > 128
            || !self
                .request
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || (!self.level.is_empty()
                && if audit {
                    !matches!(self.level.as_str(), "success" | "denied" | "failure")
                } else {
                    Level::parse(&self.level).is_none()
                })
        {
            return Err(bad());
        }
        let mut sql=if audit{
            "SELECT id,created,service_id,result,source,actor,action,'',request_id,'',NULL,'','',target FROM audit_events WHERE 1"
        }else{
            "SELECT id,created,service_id,level,source,actor,operation,message,request_id,error_code,elapsed_ms,instance,release,'' FROM logs WHERE 1"
        }.to_owned();
        let mut args = Vec::new();
        let mut exact = |test: &str, v: Value| {
            sql.push_str(test);
            args.push(v);
        };
        if !self.service.is_empty() {
            exact(" AND service_id=?", self.service.clone().into())
        }
        if !self.request.is_empty() {
            exact(
                " AND request_id<>'' AND request_id=?",
                self.request.clone().into(),
            )
        }
        if !self.level.is_empty() {
            exact(
                if audit {
                    " AND result=?"
                } else {
                    " AND level=?"
                },
                self.level.to_ascii_lowercase().into(),
            )
        }
        if let Some(n) = from {
            exact(" AND created>=?", n.into())
        }
        if let Some(n) = to {
            exact(" AND created<?", (n + 60).into())
        }
        if let Some(n) = self.before {
            exact(" AND id<?", n.into())
        }
        if !self.q.is_empty() {
            exact(
                if audit {
                    " AND instr(lower(action||' '||actor||' '||target||' '||request_id),lower(?))>0"
                } else {
                    " AND instr(lower(message||' '||operation||' '||actor||' '||error_code||' '||instance||' '||request_id),lower(?))>0"
                },
                self.q.clone().into(),
            )
        }
        exact(" ORDER BY id DESC LIMIT ?", (limit as i64).into());
        Ok((sql, args))
    }
}

#[derive(Serialize)]
struct Entry {
    id: i64,
    created: i64,
    service_id: String,
    level: String,
    source: String,
    actor: String,
    operation: String,
    message: String,
    request_id: String,
    error_code: String,
    elapsed_ms: Option<i64>,
    instance: String,
    release: String,
    target: String,
}
impl Entry {
    fn read(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            created: row.get(1)?,
            service_id: row.get(2)?,
            level: row.get(3)?,
            source: row.get(4)?,
            actor: row.get(5)?,
            operation: row.get(6)?,
            message: row.get(7)?,
            request_id: row.get(8)?,
            error_code: row.get(9)?,
            elapsed_ms: row.get(10)?,
            instance: row.get(11)?,
            release: row.get(12)?,
            target: row.get(13)?,
        })
    }
    fn render(&self, audit: bool) -> Html {
        let time = chrono::DateTime::from_timestamp(self.created, 0)
            .map(|x| x.format("%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();
        let label = match self.level.as_str() {
            "success" => "成功",
            "denied" => "拒绝",
            "failure" => "失败",
            s => s,
        };
        let mark = match self.level.as_str() {
            "success" => "ok",
            "error" | "failure" => "bad",
            "warn" | "denied" => "caution",
            _ => "",
        };
        let to = Filters {
            request: self.request_id.clone(),
            ..Default::default()
        };
        html! {
            details.log-entry data-id=(self.id){
                summary{
                    time{(time)}
                    span.log-label class=(mark){(label)}
                    span.log-body{strong{(self.service_id)} @if !self.operation.is_empty(){" · "(self.operation)}
                        @if !self.message.is_empty(){span{(self.message)}}
                        @if audit && !self.actor.is_empty(){small{(self.actor)}}
                    }
                    span.log-source{(self.source) @if let Some(ms)=self.elapsed_ms{small{(ms)" ms"}}}
                }
                dl{
                    dt{"时间 (UTC)"} dd{(chrono::DateTime::from_timestamp(self.created,0).map(|x|x.format("%Y-%m-%d %H:%M:%S").to_string()).unwrap_or_default())}
                    @for (key,value) in [("版本",&self.release),("实例",&self.instance),("操作人",&self.actor),("目标",&self.target),("错误码",&self.error_code)]{
                        @if !value.is_empty(){dt{(key)}dd{code{(value)}}}
                    }
                    @if !self.request_id.is_empty(){
                        dt{"请求 ID"}dd{code{(self.request_id)}" "
                            a href=(to.link(if audit{LOGS}else{AUDIT},None)){@if audit{"关联日志"}@else{"关联审计"}}
                            @if !audit{" · " a href=(to.link(LOGS,None)){"同一请求"}}}
                    }
                }
            }
        }
    }
    fn export(&self, audit: bool) -> serde_json::Value {
        if audit {
            serde_json::json!({"id":self.id,"created":self.created,"service_id":self.service_id,
                "source":self.source,"actor":self.actor,"action":self.operation,"result":self.level,
                "target":self.target,"request_id":self.request_id})
        } else {
            serde_json::json!(self)
        }
    }
}

#[derive(Deserialize)]
struct Policy {
    csrf: String,
    service: String,
    revision: i64,
    level: Level,
    retention_days: u16,
    max_size_mb: u16,
}

async fn change_policy(
    State(app): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<Policy>,
) -> Result<Redirect> {
    let session = app.require(&headers, &form.csrf, true).await?;
    let _serial = app
        .reload_slot
        .try_acquire()
        .map_err(|_| Error::bad("有服务正在变更，请稍后重试。"))?;
    let policy = Logging {
        level: form.level,
        retention_days: form.retention_days,
        max_size_mb: form.max_size_mb,
    };
    let id = form.service;
    let revision = form.revision;
    if !(0..i64::MAX).contains(&revision)
        || !policy.valid()
        || (id != "reign"
            && app
                .managed
                .views()
                .get(&id)
                .is_none_or(|v| v.record.is_none()))
    {
        return Err(Error::bad("请核对日志级别、保留天数与存储限额。"));
    }
    let encoded = serde_json::to_string(&policy).map_err(anyhow::Error::from)?;
    let service = id.clone();
    app.db.write(move|tx|{
        session.check(tx)?;
        let updated=if revision==0{
            tx.execute("INSERT OR IGNORE INTO log_policies(service_id,revision,policy) VALUES(?,1,?)",params![service,encoded])?
        }else{
            tx.execute("UPDATE log_policies SET policy=?,revision=revision+1 WHERE service_id=? AND revision=?",params![encoded,service,revision])?
        };
        if updated!=1{return Err(Error::bad("日志策略已经变化，请刷新后重试。"))}
        crate::audit::record(tx,&session.user.username,&service,"logs.policy","success",&encoded)?;
        Ok(())
    }).await?;
    app.logs.change(id.clone(), policy, revision + 1).await;
    Ok(Redirect::to(&format!("{LOGS}?service={id}&saved=true")))
}

fn policy_form(app: &Shared, admin: &Session, id: &str) -> Html {
    let (policy, revision) = app.logs.policy(id);
    html! {
        details.policy{
            summary{(id) " 日志策略 · " (policy.level.as_str()) " 及以上 · " (policy.retention_days) " 天 · " (policy.max_size_mb) " MiB"}
            p{"保存后立即生效，超期或超额的旧日志将自动清理。审计记录单独保留。"}
            form method="post" action="/admin/logs/policy"{
                (csrf_input(&admin.csrf))
                input type="hidden" name="service" value=(id);
                input type="hidden" name="revision" value=(revision);
                label{"最低级别" select name="level"{
                    @for value in Level::ALL{option selected[value==policy.level] value=(value.as_str()){(value.as_str())}}
                }}
                label{"保留天数" input type="number" name="retention_days" min="1" max="365" required value=(policy.retention_days);}
                label{"容量 (MiB)" input type="number" name="max_size_mb" min="1" max="4096" required value=(policy.max_size_mb);}
                button.primary{"保存策略"}
            }
        }
    }
}

fn filters(f: &Filters, views: &BTreeMap<String, View>, audit: bool, path: &str) -> Html {
    let expanded = !f.request.is_empty() || !f.from.is_empty() || !f.to.is_empty();
    html! {
        form.filters method="get" action=(path){
            div.filter-row{
                label{"服务"
                    select name="service"{
                        option value=""{"全部服务"}
                        option selected[f.service=="reign"] value="reign"{"Reign"}
                        @for(id,v)in views{
                            @if v.record.is_some(){option selected[&f.service==id] value=(id){(id)}}
                        }
                    }
                }
                label{ @if audit{"结果"}@else{"级别"}
                    select name="level"{
                        option value=""{"全部"}
                        @if audit{
                            @for(value,label)in [("success","成功"),("denied","拒绝"),("failure","失败")]{
                                option selected[f.level==value] value=(value){(label)}
                            }
                        }@else{
                            @for value in Level::ALL{option selected[value.as_str()==f.level] value=(value.as_str()){(value.as_str())}}
                        }
                    }
                }
                label.search{"关键词" input type="search" maxlength="128" name="q" placeholder=(if audit{"操作人、动作或目标"}else{"消息、操作或错误码"}) value=(f.q);}
                button.primary{"筛选"}
                a href=(path){"重置"}
            }
            details.advanced open[expanded]{
                summary{"请求 ID 与时间范围"}
                div.filter-row{
                    label.search{"请求 ID" input name="request" maxlength="128" value=(f.request) autocomplete="off";}
                    label{"开始 (UTC)" input type="datetime-local" name="from" value=(f.from);}
                    label{"结束 (UTC)" input type="datetime-local" name="to" value=(f.to);}
                }
            }
        }
    }
}
async fn history(
    State(app): State<Shared>,
    uri: Uri,
    headers: HeaderMap,
    Query(f): Query<Filters>,
) -> Result<Response> {
    let audit = uri.path().starts_with(AUDIT);
    let path = if audit { AUDIT } else { LOGS };
    let export = uri.path() != path;
    let Some(admin) = app.session(&headers).await? else {
        return if export {
            Err(Error::forbidden())
        } else {
            Ok(login_form(&app, &headers, path, None))
        };
    };
    if !admin.user.admin {
        return Err(Error::forbidden());
    }
    let limit = if export { MAX_EXPORT } else { PAGE };
    let (sql, args) = f.sql(audit, limit + 1)?;
    let db = if audit {
        &app.audit_reader
    } else {
        &app.logs.db
    };
    let mut rows = db
        .run(move |db| {
            let mut st = db.prepare(&sql)?;
            let items = st
                .query_map(params_from_iter(args), Entry::read)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(items)
        })
        .await?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let views = app.managed.views();
    let dropped = app.logs.dropped.load(Ordering::Relaxed);
    if export {
        let diagnostic = uri.path().ends_with("/diagnostic");
        let action = if diagnostic {
            "logs.diagnostic"
        } else if audit {
            "audit.export"
        } else {
            "logs.export"
        };
        let service = if f.service.is_empty() {
            "reign".to_owned()
        } else {
            f.service.clone()
        };
        app.db
            .write(move |tx| {
                admin.check(tx)?;
                crate::audit::record(tx, &admin.user.username, &service, action, "success", "")?;
                Ok(())
            })
            .await?;
        let entries: Vec<_> = rows.iter().map(|row| row.export(audit)).collect();
        let (data, mime, disposition) = if diagnostic {
            let components:Vec<_>=views.iter().filter_map(|(id,v)|{
                let r=v.record.as_ref()?;
                if !f.service.is_empty()&&f.service!=*id{return None}
                Some(serde_json::json!({"id":id,"release":r.active.manifest.release,"api_major":r.active.manifest.api_major,
                    "schema_version":r.active.manifest.schema(),"installed":r.installed,"enabled":r.enabled,"online":v.online,"active":v.active}))
            }).collect();
            (serde_json::json!({"reign":env!("CARGO_PKG_VERSION"),"generated":chrono::Utc::now().timestamp(),
                "dropped":dropped,"components":components,"logs":entries,"has_more":more}).to_string(),
                "application/json","attachment; filename=\"reign-diagnostic.json\"")
        } else {
            let mut data = String::new();
            for row in entries {
                data.push_str(&row.to_string());
                data.push('\n')
            }
            (
                data,
                "application/x-ndjson",
                if audit {
                    "attachment; filename=\"reign-audit.ndjson\""
                } else {
                    "attachment; filename=\"reign-logs.ndjson\""
                },
            )
        };
        return Ok((
            [(CONTENT_TYPE, mime), (CONTENT_DISPOSITION, disposition)],
            data,
        )
            .into_response());
    }
    let selection = &f.service;
    let title = if audit {
        "审计记录"
    } else {
        "日志中心"
    };
    Ok(shell(&admin,title,html!{
        script defer src="/resources.js"{}
        @if audit{p{"记录账号、授权、服务变更和组件上报的业务操作。普通日志清理不会删除这些记录。"}}
        @else if dropped>0{p.warning role="status"{"本次启动后有 " (dropped) " 条诊断日志因写入繁忙或失败被丢弃。"}}
        section.block.history{
            (filters(&f,&views,audit,path))
            @if !audit{
                @if f.saved{p.notice role="status"{"日志策略已更新。"}}
                @if selection.is_empty(){p.hint{"按服务筛选后，可调整日志级别和保留期限。"}}
                @else if selection=="reign"||views.contains_key(selection){(policy_form(&app,&admin,selection))}
            }
        }
        div.history-tools{
            @if f.before.is_none(){button id="live-toggle" type="button" aria-pressed="false"{"自动刷新"}}
            @else{a href=(f.link(path,None)){"返回最新"}}
            small id="feed-status" role="status"{"按时间倒序 · UTC"}
            div.grow{}
            a download href=(f.link(&format!("{path}/download"),f.before)){"导出记录"}
            @if !audit{a download href=(f.link("/admin/logs/diagnostic",f.before)){"下载诊断包"}}
        }
        section.block.feed id="history-feed" aria-label=(title){
            @if rows.is_empty(){p.empty{"没有匹配的记录。"}}
            @for entry in &rows{(entry.render(audit))}
            @if more && let Some(last)=rows.last(){a.next-page href=(f.link(path,Some(last.id))){"查看更早记录"}}
        }
        p.footnote{"每页最多 " (PAGE) " 条。导出从当前页开始，最多包含 " (MAX_EXPORT) " 条匹配记录。"}
    }).into_response())
}
