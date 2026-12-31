use super::Grant;
use crate::{
    App,
    auth::{Session, User, csrf, secret},
    config::Client,
};
use axum::{
    http::HeaderMap,
    response::{IntoResponse, Response},
};
use maud::{DOCTYPE, Html, html};

fn document(title: &str, content: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="zh-CN" {
            head{
                meta charset="utf-8";
                meta name="viewport" content="width=device-width,initial-scale=1";
                title{(title)" · Reign"}
                link rel="icon" href="/mark.svg";
                link rel="stylesheet" href="/style.css";
            }
            body{(content)}
        }
    }
}

fn source_link() -> Html {
    html! {
        footer.source {
            "Reign " (env!("CARGO_PKG_VERSION")) " · "
            a href=(concat!(env!("CARGO_PKG_REPOSITORY"), "/tree/v", env!("CARGO_PKG_VERSION"))) rel="noreferrer noopener" target="_blank" {"源代码"}
            " · "
            a href=(concat!(env!("CARGO_PKG_REPOSITORY"), "/blob/v", env!("CARGO_PKG_VERSION"), "/LICENSE")) rel="noreferrer noopener" target="_blank" {"AGPLv3"}
            " · "
            a href=(concat!(env!("CARGO_PKG_REPOSITORY"), "/blob/v", env!("CARGO_PKG_VERSION"), "/ROUTE-EXCEPTION")) rel="noreferrer noopener" target="_blank" {"Route 链接许可"}
        }
    }
}

fn brand() -> Html {
    html! { a.brand href="/" {img src="/mark.svg" alt="" width="32" height="32"; "Reign"} }
}

pub(super) fn standalone(title: &str, content: Html) -> Html {
    document(
        title,
        html! {
            main.split {
                aside.identity {
                    div.org{ "R Open Source" }
                    img.emblem src="/identity.svg" alt="";
                    div.caption { "一个账号，连接你的应用。" }
                }
                section.entry{
                    div.sheet{
                        (brand())
                        h1{(title)}
                        (content)
                        (source_link())
                    }
                }
            }
        },
    )
}

pub(super) fn csrf_input(token: &str) -> Html {
    html! {input type="hidden" name="csrf" value=(token);}
}

fn warning(error: Option<&str>) -> Html {
    html! {@if let Some(msg)=error{p.warning role="alert"{(msg)}}}
}

pub fn login_form(app: &App, headers: &HeaderMap, next: &str, error: Option<&str>) -> Response {
    let nonce = app
        .cookie(headers, "login")
        .map(str::to_string)
        .unwrap_or_else(secret);
    let mut res=standalone("登录账号",html!{
        p.lead{
            @if next.starts_with("/oauth/authorize?") {"登录后，核对应用请求的权限。"}
            @else if next.starts_with("/device") {"登录后，确认新设备的授权请求。"}
            @else {"使用 R Open Source 账号继续。"}
        }
        (warning(error))
        form.stack method="post" action="/login" {
            (csrf_input(&csrf(&nonce)))
            input type="hidden" name="next" value=(next);
            label{"用户名" input name="username" autocomplete="username" required maxlength="48" placeholder="输入用户名";}
            label{"密码" input type="password" name="password" autocomplete="current-password" required maxlength="256" placeholder="输入密码";}
            button.primary type="submit" {"登录"}
        }
        p.help {"还没有账号？请联系服务管理员。"}
    }).into_response();
    app.set_cookie(&mut res, "login", &nonce, 900);
    res
}

pub fn message(title: &str, text: &str) -> Html {
    standalone(
        title,
        html! {
            p.lead{(text)}
            a.button.primary href="/" {"返回账号中心"}
        },
    )
}

pub fn device_input(error: Option<&str>) -> Html {
    standalone(
        "连接设备",
        html! {
            p.lead {"输入客户端显示的 8 位授权码。"}
            (warning(error))
            form.stack method="get" action="/device" {
                label{"设备授权码" input.code name="user_code" required autocomplete="one-time-code" maxlength="12" placeholder="XXXX-XXXX";}
                button.primary type="submit" {"继续"}
                a.back href="/" {"返回账号中心"}
            }
        },
    )
}

fn permissions(app: &App, scopes: &str) -> Html {
    let registry = app.registry();
    html! {
        ul.permissions{
            @for scope in scopes.split(' '){
                li {
                    @match scope {
                        "profile"=>{"读取你的用户名、显示名称和账号标识"}
                        "offline_access"=>{"在你离线时保持访问，最长 30 天"}
                        other=>{
                            @if let Some(label)=app.managed.permission(other){(label)}
                            @else if let Some((id,access))=other.split_once(':'){
                                @let name=registry.get(id).map(|p|p.manifest.name.as_str()).unwrap_or(id);
                                @if access=="read"{"读取"}@else{"读取和修改"}
                                "「"(name)"」中的个人数据"
                            }
                        }
                    }
                }
            }
        }
    }
}

pub fn consent(
    app: &App,
    session: &Session,
    client: &Client,
    scope: &str,
    ticket: &str,
    code: Option<&str>,
) -> Html {
    standalone(
        "确认授权",
        html! {
            p.lead{strong{(client.name)} " 请求使用你的账号 " strong{(session.user.username)} "。"}
            @if let Some(value)=code {
                div.device{
                    strong.code{(value)}
                    p{"仅在你刚刚发起登录，且设备显示相同授权码时允许。"}
                }
            }
            (permissions(app,scope))
            form.actions method="post" action=(if code.is_some(){"/device"}else{"/oauth/authorize"}) {
                (csrf_input(&session.csrf))
                input type="hidden" name="ticket" value=(ticket);
                button name="decision" value="deny" {"拒绝"}
                button.primary name="decision" value="allow" {"允许访问"}
            }
            p.help{"你可以随时在账号中心撤销授权。"}
        },
    )
}

pub(super) fn shell(session: &Session, title: &str, main: Html) -> Html {
    document(
        title,
        html! {
            header.bar{div.wrap{
                (brand())
                nav{
                    @for (path,label) in [("/","我的账号"),("/admin/connect","连接客户端"),("/admin/users","用户管理"),("/admin/services","服务中心"),("/admin/data","数据与配置"),("/admin/logs","日志中心"),("/admin/audit","审计记录"),("/admin/modules","Wasm 模块")]{
                        @if path=="/"||session.user.admin{a.active[title==label] href=(path){(label)}}
                    }
                }
                form method="post" action="/logout"{
                    (csrf_input(&session.csrf))
                    button.quiet{"退出登录"}
                }
            }}
            main.workspace{
                h1{(title)}
                (main)
                (source_link())
            }
        },
    )
}

fn role(user: &User) -> &'static str {
    if user.admin { "管理员" } else { "成员" }
}

pub fn account(app: &App, session: &Session, grants: &[Grant]) -> Html {
    let user = &session.user;
    shell(
        session,
        "我的账号",
        html! {
            div.profile{
                div.avatar{(user.display_name.chars().next().unwrap_or('R'))}
                div.grow{h2{(user.display_name)} p{"@"(user.username)" · "(role(user))}}
                a.button.primary href="/device" {"连接设备"}
            }
            section.block{
                h2{"已授权的应用"}
                @if grants.is_empty(){
                    p.empty{"还没有已授权的应用。从客户端发起登录后，你可以在这里管理授权。"}
                }
                @for grant in grants{
                    div.row{
                        div.grow {
                            strong{(app.client(&grant.client).map(|c|c.name).unwrap_or_else(||grant.client.clone()))}
                            @if let Some(date)=chrono::DateTime::from_timestamp(grant.created,0){
                                small{"授权于 "(date.format("%Y-%m-%d %H:%M UTC"))}
                            }
                            (permissions(app,&grant.scope))
                        }
                        form method="post" action="/account/revoke"{
                            (csrf_input(&session.csrf))
                            input type="hidden" name="grant" value=(grant.id);
                            button.danger{"撤销授权"}
                        }
                    }
                }
            }
            details.block{
                summary{"修改密码"}
                p{"修改后，所有浏览器和客户端都需要重新登录。"}
                form.stack.compact action="/account/password" method="post"{
                    (csrf_input(&session.csrf))
                    label{"当前密码" input type="password" name="current" required autocomplete="current-password";}
                    label{"新密码" input type="password" name="password" required minlength="12" autocomplete="new-password" placeholder="至少 12 个字符";}
                    label{"确认新密码" input type="password" name="confirm" required minlength="12" autocomplete="new-password";}
                    button.primary {"更新密码"}
                }
            }
        },
    )
}

pub fn users(session: &Session, list: &[User], notice: Option<&str>) -> Html {
    shell(
        session,
        "用户管理",
        html! {
            @match notice{
                Some("created")=>{p.notice role="status"{"已创建用户。"}}
                Some("updated")=>{p.notice role="status"{"已更新用户权限，并注销该用户的所有登录。"}}
                _=>{}
            }
            details.block{
                summary{"创建用户"}
                form.stack.compact method="post" action="/admin/users"{
                    (csrf_input(&session.csrf))
                    label{"用户名" input required name="username" minlength="3" maxlength="48" placeholder="3 至 48 位字母、数字、点、横线或下划线";}
                    label{"显示名称" input name="display_name" maxlength="64" placeholder="选填，默认使用用户名";}
                    label{"初始密码" input type="password" required autocomplete="new-password" minlength="12" name="password" placeholder="至少 12 个字符";}
                    label{"角色" select name="role" {option value="member"{"成员"} option value="admin"{"管理员"}}}
                    button.primary{"创建账号"}
                }
            }
            section.block{
                h2{"全部用户（"(list.len())"）"}
                @for user in list{
                    div.row{
                        div.grow{
                            strong{(user.display_name)}
                            small{"@"(user.username)" · "(role(user))}
                        }
                        @if !user.active{span.inactive{"已停用"}}@else{span.enabled{"已启用"}}
                        @if user.id==session.user.id{small{"当前账号"}}@else{
                            details.control{
                                summary{"管理"}
                                form.stack method="post" action="/admin/users/access"{
                                    p{"变更后该用户的所有设备会退出登录。"}
                                    (csrf_input(&session.csrf))
                                    input type="hidden" name="user_id" value=(user.id);
                                    @if user.admin {button name="action" value="demote"{"设为成员"}}
                                    @else {button name="action" value="promote"{"设为管理员"}}
                                    @if user.active {button.danger name="action" value="disable"{"停用账号"}}
                                    @else {button name="action" value="enable"{"启用账号"}}
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

pub fn modules(app: &App, session: &Session, reloaded: bool) -> Html {
    let registry = app.registry();
    shell(
        session,
        "Wasm 模块",
        html! {
            @if reloaded{p.notice role="status"{"已重新加载模块。"}}
            div.row{
                p.grow{"更新模块目录后重新加载，运行中的服务会继续处理请求。"}
                form action="/admin/modules/reload" method="post"{
                    (csrf_input(&session.csrf))
                    button.primary{"重新加载"}
                }
            }
            section.block{
                h2{"已加载模块（"(registry.len())"）"}
                @if registry.is_empty(){p.empty{"尚未安装模块。将同名的 .toml 和 .wasm 文件放入模块目录后，点击重新加载。"}}
                @for plugin in registry.values(){
                    @let m=&plugin.manifest;
                    div.row{div.grow{
                        strong{(m.name)"  "(m.version)}
                        @for route in &m.routes{
                            div.endpoint{
                                code{(m.id)" / 1 / "(route.operation())}
                                code{(route.scope(&m.id))}
                            }
                        }
                    }}
                }
            }
            section.block{
                h2{"静态客户端"}
                @for client in &app.cfg.clients{
                    div.row{div.grow{
                        strong{(client.name)} small{(client.id)}
                        @if client.native_login{p{"内置 Route 登录"}}
                        @if !client.redirect_uris.is_empty(){p{"浏览器授权 · PKCE"}}
                        @if client.device_flow{p{"支持设备码登录"}}
                        code{(client.scopes.join(" "))}
                    }}
                }
            }
        },
    )
}
