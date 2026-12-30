// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reign_client::{
    NativeClient,
    route::address::{VersionMark, generate_device_key},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

pub async fn generate(path: &Path) -> Result<()> {
    let device = generate_device_key().await?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).context("需要一个新的设备密钥文件路径")?;
    file.write_all(&device.secret)?;
    file.sync_all()?;
    println!("{}", B64.encode(device.public));
    Ok(())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    pin: String,
    mark: VersionMark,
}

fn private_file(path: &Path, max: u64) -> Result<File> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && meta.len() <= max,
        "配对数据类型或大小不正确"
    );
    let file = File::open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            file.metadata()?.mode() & 0o077 == 0,
            "设备密钥与版本记录只允许当前用户访问"
        );
    }
    Ok(file)
}

pub async fn load(
    file: &Path,
    key: &Path,
    pin: &str,
    client_id: &str,
    uri: Option<&str>,
) -> Result<NativeClient> {
    let mut input = private_file(key, 32)?;
    input.try_lock().context("设备密钥正在使用，请稍后重试")?;
    let mut secret = Zeroizing::new([0u8; 32]);
    input.read_exact(&mut *secret)?;
    let mut sidecar = key.as_os_str().to_owned();
    sidecar.push(".route-mark");
    let state = Path::new(&sidecar);
    let previous: Option<Saved> = if state.try_exists()? {
        let v: Saved = serde_json::from_reader(private_file(state, 1024)?)?;
        ensure!(
            v.pin.eq_ignore_ascii_case(pin.trim()),
            "与已保存的配对指纹不符"
        );
        Some(v)
    } else {
        None
    };
    let mut offer = Vec::new();
    File::open(file)?.take(16385).read_to_end(&mut offer)?;
    let (client, mark) = NativeClient::paired(
        &offer,
        pin,
        &secret[..],
        previous.as_ref().map(|p| &p.mark),
        client_id,
        uri,
    )
    .await?;
    if !previous.is_some_and(|v| v.mark == mark) {
        let parent = state
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer(
            temp.as_file_mut(),
            &Saved {
                pin: pin.trim().into(),
                mark,
            },
        )?;
        temp.as_file().sync_all()?;
        temp.persist(state)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
    }
    drop(input);
    Ok(client)
}
