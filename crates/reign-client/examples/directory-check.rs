// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! The directory integration test keeps one client and one grant alive while
//! the test runner stops the old server and moves both host and port.
use anyhow::{Context, Result, ensure};
use reign_client::NativeClient;
use reign_client::route::{
    Code, Codec, Credentials, Mode, Open, Protection, address::AddressClient,
};
use reign_client::{DirectoryCheckpoint, DirectoryOptions, route::address::VersionMark};
use std::io::{BufRead, Write};
use zeroize::Zeroizing;

struct DenySave;
#[reign_client::route::async_trait]
impl DirectoryCheckpoint for DenySave {
    async fn save(&self, _: VersionMark) -> Result<()> {
        anyhow::bail!("test checkpoint failure")
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let invitation = std::fs::read(args.next().context("missing test offer")?)?;
    let key = Zeroizing::new(std::fs::read(args.next().context("missing test key")?)?);
    let pin = args.next().context("missing test fingerprint")?;
    let (client, _) =
        NativeClient::paired(&invitation, &pin, &key, None, "reign-cli", None).await?;
    let client = client.tcp_only(true);
    let cfg = client.address_config()?;
    let uri = client
        .online_directory()
        .context("missing test directory")?;
    let mut directory = AddressClient::new(cfg.trust.clone());
    directory.direct_server_name = Some("directory.route.invalid".into());
    directory.settings.paths = reign_client::route::Paths::TcpTls;
    // Only a read-only endpoint lookup belongs on this listener.
    ensure!(
        directory
            .connect(uri, Credentials::new("reign-access", vec![5; 43]))
            .await
            .is_err()
    );
    let probe = directory
        .connect(uri, Credentials::new("route-directory-v1", vec![7; 16]))
        .await?;
    let op = Open::new(
        "core",
        1,
        "identity.get",
        Mode::Unary,
        Codec::Json,
        Protection::Transport,
        3000,
    );
    ensure!(matches!(probe.unary(op, "{}").await, Err(Code::Forbidden)));
    probe.close();
    let (blocked, _) = NativeClient::paired_with_directory(
        &invitation,
        &pin,
        &key,
        None,
        "reign-cli",
        None,
        DirectoryOptions {
            legacy_directory: None,
            checkpoint: Some(std::sync::Arc::new(DenySave)),
        },
    )
    .await?;
    ensure!(blocked.begin(&["profile"]).await.is_err());
    let mut input = std::io::stdin().lock().lines();
    let password = input.next().context("missing test password")??;
    let tokens = client
        .begin(&["profile"])
        .await?
        .approve("admin", password)
        .await?;
    let first = client.connect(&tokens).await?;
    let port = first.peer().address.port();
    first.close();
    println!("ready {port}");
    std::io::stdout().flush()?;
    ensure!(input.next().context("missing switch")?? == "switch");
    let next = client.connect(&tokens).await?;
    ensure!(
        next.peer().address.port() != port,
        "old endpoint was reused"
    );
    println!("moved {}", next.peer().address.port());
    next.close();
    client.revoke(&tokens).await?;
    Ok(())
}
