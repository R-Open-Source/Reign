// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! End-to-end negative checks, run against a disposable instance by tests/e2e.py.
use anyhow::{Context, Result, ensure};
use oauth2::PkceCodeChallenge;
use reign_client::{
    NativeClient, TokenResponse, TrustedServer,
    route::{Codec, Connection, Credentials, Mode, Open, Protection},
};
use serde_json::{Value, json};
use std::io;

async fn call(c: &Connection, op: &str, body: Value) -> Result<Value> {
    let req = Open::new(
        "core",
        1,
        op,
        Mode::Unary,
        Codec::Json,
        Protection::Transport,
        10000,
    );
    let bytes = c.unary(req, serde_json::to_vec(&body)?).await?;
    Ok(serde_json::from_slice(&bytes)?)
}
async fn start(c: &NativeClient) -> Result<Connection> {
    let (_, proof) = PkceCodeChallenge::new_random_sha256();
    Ok(c.route_config()
        .await?
        .connect(Credentials::new("reign-login", proof.secret().as_bytes()))
        .await?)
}
// A real signed package must also work with no Portal running. The request
// uses the original personal space after restart or full recovery.
async fn product(server: TrustedServer, password: &str) -> Result<()> {
    let client = NativeClient::new(server, "relay-lab-cli")?;
    let login = client.begin(&["profile", "relay-lab:read"]).await?;
    ensure!(
        login
            .consent
            .permissions
            .iter()
            .any(|p| p.id == "relay-lab:read" && p.label.contains("联调服务"))
    );
    let tokens = login.approve("admin", password.into()).await?;
    let channel = client.connect(&tokens).await?;
    let list = call(&channel, "services.list", json!({})).await?;
    ensure!(list["services"][0]["service_id"] == "relay-lab");
    let op = |name: &str| {
        Open::new(
            "relay-lab",
            1,
            name,
            Mode::Unary,
            Codec::Json,
            Protection::Transport,
            5000,
        )
    };
    let bytes = channel.unary(op("record.get"), "{}").await?;
    let value: Value = serde_json::from_slice(&bytes)?;
    ensure!(value["value"]["number"] == 72);
    ensure!(channel.unary(op("record.put"), "{}").await.is_err());
    channel.close();
    client.revoke(&tokens).await?;
    println!("Native Route signed product readback without a Portal and write denial OK");
    Ok(())
}
#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let address = std::env::args().nth(1).context("address")?;
    let pin = std::env::args().nth(2).context("pin")?;
    let mut pass = String::new();
    io::stdin().read_line(&mut pass)?;
    let pass = pass.trim_end();
    let offer = NativeClient::discover(&address).await?;
    ensure!(offer.verify(&"0".repeat(64)).is_err());
    let server = NativeClient::discover(&address).await?.verify(&pin)?;
    if std::env::args().nth(3).as_deref() == Some("--product") {
        return product(server, pass).await;
    }
    let saved = serde_json::to_vec(&server)?;
    let server: TrustedServer = serde_json::from_slice(&saved)?;
    ensure!(server.with_address("https://localhost").is_err());
    ensure!(
        NativeClient::new(server.clone(), "browser-only")?
            .begin(&["profile"])
            .await
            .is_err()
    );
    let app = NativeClient::new(server.with_address(&address)?, "native-only")?;
    ensure!(app.begin(&["profile", "unregistered:read"]).await.is_err());
    let login = app.begin(&["profile"]).await?;
    ensure!(login.consent.client_id == "native-only");
    login.cancel().await?;
    ensure!(
        app.begin(&["profile"])
            .await?
            .approve("native-check", "incorrect".into())
            .await
            .is_err()
    );

    for op in ["identity.get", "services.list", "portal.request"] {
        let conn = start(&app).await?;
        ensure!(call(&conn, op, json!({})).await.is_err());
        conn.close();
    }
    for correct in [false, true] {
        let conn = start(&app).await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let reply = call(
            &conn,
            "login.begin",
            json!({"client_id":"native-only","scope":"profile","challenge":challenge.as_str()}),
        )
        .await?;
        let proof = json!({"ticket":reply["ticket"],"username":"native-check","password":pass});
        let other = start(&app).await?;
        ensure!(call(&other, "login.approve", proof.clone()).await.is_err());
        other.close();
        let approved = call(&conn, "login.approve", proof).await?;
        let exchange = json!({"code":approved["code"],"verifier":verifier.secret()});
        if !correct {
            ensure!(
                call(
                    &conn,
                    "login.exchange",
                    json!({"code":approved["code"],"verifier":"invalid"})
                )
                .await
                .is_err()
            );
        } else {
            let tokens = call(&conn, "login.exchange", exchange.clone()).await?;
            ensure!(tokens["access_token"].is_string() && tokens["refresh_token"].is_null());
        }
        ensure!(call(&conn, "login.exchange", exchange).await.is_err());
        conn.close();
    }
    for tcp in [false, true] {
        let client = app.clone().tcp_only(tcp);
        let consent = client.begin(&["profile", "offline_access"]).await?;
        let t = consent.approve("native-check", pass.into()).await?;
        let p = client.profile(&t).await?;
        ensure!(p.username == "native-check");
        let live = client.connect(&t).await?;
        let old = t.refresh_token().context("refresh")?.secret();
        let current = client.refresh(old).await?;
        client.reauthenticate(&live, &current).await?;
        ensure!(client.profile(&t).await.is_err());
        ensure!(client.profile(&current).await?.sub == p.sub);
        if tcp {
            ensure!(client.refresh(old).await.is_err());
        } else {
            client.revoke(&current).await?;
        }
        ensure!(client.profile(&current).await.is_err());
        live.close();
    }
    println!(
        "Native Route pinning, isolation, consent, PKCE, replay, rotation, REAUTH and revocation OK"
    );
    Ok(())
}
