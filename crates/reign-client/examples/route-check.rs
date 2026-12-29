// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Test adapter. Credentials are read through stdin only.
use anyhow::Result;
use reign_client::{
    ReignClient,
    route::{self, Codec, Credentials, Mode, Open, Paths, Protection},
};
use serde_json::{Value, json};
use std::io::Write;

#[tokio::main(worker_threads = 2)]
async fn main() -> Result<()> {
    let mut raw = String::new();
    std::io::stdin().read_line(&mut raw)?;
    let v: Value = serde_json::from_str(&raw)?;
    let client = ReignClient::new(v["issuer"].as_str().unwrap(), "probe")?;
    let mut cfg = client.route_config().await?;
    cfg.settings.paths = if v["tcp"] == true {
        Paths::TcpTls
    } else {
        Paths::Quic
    };
    if v["wrong_name"] == true {
        cfg.server_name = "wrong.invalid".into();
    }
    let credentials = Credentials::new("reign-access", v["token"].as_str().unwrap().as_bytes());
    let conn = match cfg.connect(credentials).await {
        Ok(conn) => conn,
        Err(route::ConnectError::Route(code)) => {
            println!("{}", json!({"error":code.as_str()}));
            return Ok(());
        }
        Err(e) => {
            println!("{}", json!({"error":format!("{e:?}")}));
            return Ok(());
        }
    };
    let result = rpc(&conn, &v).await;
    conn.close();
    let output = match result {
        Ok(body) => {
            json!({"data":body,"transport":format!("{:?}",conn.peer().transport),"tls":conn.peer().tls_version()})
        }
        Err(code) => json!({"error":code.as_str()}),
    };
    println!("{output}");
    Ok(())
}
async fn rpc(conn: &route::Connection, v: &Value) -> route::Result<Value> {
    let mode = if v["bidi"] == true {
        Mode::Bidi
    } else {
        Mode::Unary
    };
    let mut open = Open::new(
        v["id"].as_str().unwrap(),
        1,
        v["op"].as_str().unwrap(),
        mode,
        Codec::Json,
        Protection::Transport,
        5000,
    );
    open.space_hint = v["space"].as_str().map(str::to_string);
    if v["opaque"] == true {
        open.codec = Codec::Bytes;
        open.protection = Protection::EndToEnd;
        let mut stream = conn
            .open_ciphertext(open, route::CallLimits::default())
            .await?;
        // Binary test vector for the ciphertext-only transport. No production payload.
        let data: Vec<_> = (0..131_073).map(|i| (i % 256) as u8).collect();
        stream.send(data.clone()).await?;
        stream.finish()?;
        if stream.recv().await?.as_deref() != Some(&data) || stream.recv().await?.is_some() {
            return Err(route::Code::Protocol);
        }
        return Ok(json!({"echoed":data.len()}));
    }
    let req = v["body"].to_string();
    let bytes = if mode == Mode::Bidi {
        let mut stream = conn.open(open).await?;
        stream.send(req.clone()).await?;
        let echoed = stream.recv().await?.ok_or(route::Code::Protocol)?;
        if echoed != req {
            return Err(route::Code::Protocol);
        }
        if let Some(wait) = v["wait_ms"].as_u64() {
            println!(r#"{{"ready":true}}"#);
            let _ = std::io::stdout().flush();
            if v["prompt"] == true {
                let mut next = String::new();
                std::io::stdin()
                    .read_line(&mut next)
                    .map_err(|_| route::Code::Cancelled)?;
                if !next.trim().is_empty() {
                    conn.reauthenticate(Credentials::new("reign-access", next.trim().as_bytes()))
                        .await?;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            stream.send(req).await?;
            if stream.recv().await?.as_ref() != Some(&echoed) {
                return Err(route::Code::Protocol);
            }
        }
        stream.finish()?;
        if stream.recv().await?.is_some() {
            return Err(route::Code::Protocol);
        }
        echoed
    } else {
        conn.unary(open, req).await?
    };
    serde_json::from_slice(&bytes).map_err(|_| route::Code::Protocol)
}
