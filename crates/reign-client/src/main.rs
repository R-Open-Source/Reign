// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use anyhow::{Context, Result, ensure};
use clap::Parser;
use reign_client::NativeClient;
use reign_client::{ReignClient, TokenResponse};
use std::io::{self, IsTerminal, Write};

#[derive(Parser)]
#[command(version, about)]
struct Options {
    /// Route 服务地址。默认直接登录，不启动浏览器
    #[arg(long,default_value="route://localhost:8788",conflicts_with_all=["device","no_open"])]
    server: String,
    /// 通过独立渠道核对的 Reign 根证书 SHA-256
    #[arg(long)]
    fingerprint: Option<String>,
    /// 直接登录用户名，密码只从终端或标准输入读取
    #[arg(long)]
    username: Option<String>,
    /// 指定指纹和用户名后明确批准命令行所请求的权限
    #[arg(long,requires_all=["fingerprint","username"])]
    approve: bool,
    /// 只使用 Route TCP + TLS 1.3
    #[arg(long)]
    tcp: bool,
    /// 兼容旧浏览器 OAuth 登录的账号入口
    #[arg(long, conflicts_with_all=["server","username","fingerprint","approve","tcp"])]
    issuer: Option<String>,
    #[arg(long, default_value = "reign-cli")]
    client_id: String,
    /// 通过设备码登录，适用于远程终端
    #[arg(long, conflicts_with = "no_open")]
    device: bool,
    /// 手动在本机浏览器打开链接
    #[arg(long)]
    no_open: bool,
    /// 验证刷新令牌轮换，随后撤销本次授权
    #[arg(long)]
    verify: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Options::parse();

    let mut scopes = vec!["profile"];
    if args.verify {
        scopes.push("offline_access");
    }
    if args.issuer.is_none() && !args.device && !args.no_open {
        return direct(&args, &scopes).await;
    }
    ensure!(
        !args.approve && args.username.is_none() && args.fingerprint.is_none() && !args.tcp,
        "不能将原生登录参数用于浏览器模式"
    );
    let client = ReignClient::new(
        args.issuer.as_deref().unwrap_or("http://localhost:8780"),
        &args.client_id,
    )?;
    let mut tokens = if args.device {
        client
            .device_login(&scopes, |url, code| {
                println!("打开 {url} 并输入设备码 {code}")
            })
            .await?
    } else {
        client
            .browser_login(&scopes, |url| {
                if args.no_open || open::that(url).is_err() {
                    println!("在本机浏览器中打开 {url}");
                }
                Ok(())
            })
            .await?
    };
    let user = client.profile(&tokens).await?;
    println!("已登录 {} (@{})", user.display_name, user.username);
    if args.verify {
        let refresh = tokens
            .refresh_token()
            .ok_or_else(|| anyhow::anyhow!("缺少刷新令牌"))?;
        tokens = client.refresh(refresh.secret()).await?;
        anyhow::ensure!(
            user.sub == client.profile(&tokens).await?.sub,
            "账号发生变化"
        );
        client.revoke(&tokens).await?;
        println!("刷新成功，已撤销本次授权。");
    }
    Ok(())
}

fn line(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut s = String::new();
    io::stdin().read_line(&mut s)?;
    Ok(s.trim_end_matches(['\r', '\n']).to_owned())
}
async fn direct(args: &Options, scopes: &[&str]) -> Result<()> {
    let offer = NativeClient::discover(&args.server).await?;
    eprintln!("{}  SHA-256 {}", args.server, offer.fingerprint());
    let trusted = match args.fingerprint.as_deref() {
        Some(pin) => offer.verify(pin)?,
        None => {
            ensure!(
                io::stdin().is_terminal(),
                "首次连接请指定 --fingerprint，指纹由管理员独立提供"
            );
            offer.verify(&line("输入管理员提供的完整指纹  ")?)?
        }
    };
    let client = NativeClient::new(trusted, &args.client_id)?.tcp_only(args.tcp);
    let login = client.begin(scopes).await?;
    eprintln!("{} 请求访问", login.consent.name);
    for item in &login.consent.permissions {
        eprintln!("  {}  {}", item.id, item.label)
    }
    if !args.approve
        && (!io::stdin().is_terminal() || line("确认登录并授权？[y/N]  ")?.to_lowercase() != "y")
    {
        login.cancel().await?;
        anyhow::bail!("已取消")
    }
    let username = match &args.username {
        Some(u) => u.clone(),
        None => line("账号  ")?,
    };
    let password = if io::stdin().is_terminal() {
        rpassword::prompt_password("密码  ")?
    } else {
        line("")?
    };
    let tokens = login.approve(&username, password).await?;
    let me = client.profile(&tokens).await?;
    println!("已登录 {} (@{})", me.display_name, me.username);
    if args.verify {
        let conn = client.connect(&tokens).await?;
        let fresh = client
            .refresh(tokens.refresh_token().context("缺少刷新令牌")?.secret())
            .await?;
        client.reauthenticate(&conn, &fresh).await?;
        ensure!(client.profile(&fresh).await?.sub == me.sub, "账号发生变化");
        client.revoke(&fresh).await?;
        conn.close();
        println!("Route 原生登录、刷新、连接续期及撤销成功。");
    }
    Ok(())
}
