// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use anyhow::Result;
use clap::Parser;
use reign_client::{ReignClient, TokenResponse};

#[derive(Parser)]
#[command(version, about)]
struct Options {
    #[arg(long, default_value = "http://localhost:8780")]
    issuer: String,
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
    let client = ReignClient::new(&args.issuer, &args.client_id)?;
    let mut scopes = vec!["profile"];
    if args.verify {
        scopes.push("offline_access");
    }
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
