// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use reign_client::{
    DirectoryCheckpoint, DirectoryOptions, NativeClient,
    route::address::{VersionMark, generate_device_key},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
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

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Saved {
    pin: String,
    mark: VersionMark,
    #[serde(default)]
    offer: Option<String>,
    #[serde(default)]
    legacy_directory: Option<String>,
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

pub fn show_public(key: &Path) -> Result<()> {
    let mut secret = Zeroizing::new([0u8; 32]);
    private_file(key, 32)?.read_exact(&mut *secret)?;
    ensure!(secret[..] != [0; 32], "设备密钥无效");
    let device = aws_lc_rs::agreement::PrivateKey::from_private_key(
        &aws_lc_rs::agreement::X25519,
        &secret[..],
    )
    .map_err(|_| anyhow::anyhow!("设备密钥无效"))?;
    let public = device
        .compute_public_key()
        .map_err(|_| anyhow::anyhow!("无法读取设备公钥"))?;
    println!("{}", B64.encode(public.as_ref()));
    Ok(())
}

fn read_saved(path: &Path) -> Result<Option<Saved>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(serde_json::from_reader(private_file(
        path,
        48 * 1024,
    )?)?))
}

#[derive(Clone)]
struct DiskState {
    key: PathBuf,
    path: PathBuf,
    pin: String,
    offer: String,
    legacy_directory: Option<String>,
}
impl DiskState {
    // The caller holds the lock on the stable key inode. Atomic rename of a
    // sidecar never releases that lock, including during competing logins.
    fn persist(&self, mark: VersionMark) -> Result<()> {
        let next = Saved {
            pin: self.pin.clone(),
            mark,
            offer: Some(self.offer.clone()),
            legacy_directory: self.legacy_directory.clone(),
        };
        if let Some(prior) = read_saved(&self.path)? {
            ensure!(
                prior.pin.eq_ignore_ascii_case(&next.pin) && prior.mark.id == next.mark.id,
                "设备已绑定其他入口"
            );
            ensure!(
                next.mark.version > prior.mark.version || next.mark == prior.mark,
                "拒绝过旧或冲突的目录版本"
            );
            if prior == next {
                return Ok(());
            }
        }
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        serde_json::to_writer(temp.as_file_mut(), &next)?;
        temp.as_file().sync_all()?;
        temp.persist(&self.path)?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    }
}

#[reign_client::route::async_trait]
impl DirectoryCheckpoint for DiskState {
    async fn save(&self, mark: VersionMark) -> Result<()> {
        let disk = self.clone();
        tokio::task::spawn_blocking(move || {
            let lock = private_file(&disk.key, 32)?;
            lock.try_lock().context("设备密钥正被另一进程使用")?;
            disk.persist(mark)
        })
        .await?
    }
}

pub async fn load(
    file: Option<&Path>,
    key: &Path,
    pin: Option<&str>,
    client_id: &str,
    uri: Option<&str>,
    legacy_directory: Option<&str>,
) -> Result<NativeClient> {
    let mut input = private_file(key, 32)?;
    input.try_lock().context("设备密钥正在使用，请稍后重试")?;
    let mut secret = Zeroizing::new([0u8; 32]);
    input.read_exact(&mut *secret)?;
    let mut path = key.as_os_str().to_owned();
    path.push(".route-mark");
    let path = PathBuf::from(path);
    let previous = read_saved(&path)?;
    let link = uri
        .filter(|s| s.contains('#'))
        .map(str::parse::<reign_client::DeviceLink>)
        .transpose()?;
    if let Some(link) = &link {
        ensure!(
            file.is_none() && legacy_directory.is_none(),
            "设备专属链接不能与配对文件或目录参数混用"
        );
        ensure!(
            pin.is_none_or(|p| p.trim().eq_ignore_ascii_case(link.fingerprint())),
            "指定的配对指纹与设备链接不符"
        );
    }
    let uri = uri.filter(|_| link.is_none());
    let pin = link
        .as_ref()
        .map(|l| l.fingerprint())
        .or(pin)
        .or_else(|| previous.as_ref().map(|p| p.pin.as_str()))
        .context("首次配对需要独立核验的指纹")?
        .trim();
    if let Some(v) = &previous {
        ensure!(v.pin.eq_ignore_ascii_case(pin), "与已保存的配对指纹不符");
    }
    let saved_directory = previous
        .as_ref()
        .and_then(|p| p.legacy_directory.as_deref());
    if let (Some(old), Some(new)) = (saved_directory, legacy_directory) {
        ensure!(old == new, "不能替换已保存的目录入口");
    }
    let legacy_directory = legacy_directory.or(saved_directory).map(str::to_owned);
    let offer = if let Some(link) = &link {
        ensure!(
            saved_directory.is_none(),
            "已启用在线目录的设备不能改用离线链接"
        );
        link.pairing_file()
    } else if let Some(file) = file {
        let mut data = String::new();
        File::open(file)?.take(16_385).read_to_string(&mut data)?;
        data
    } else {
        previous
            .as_ref()
            .and_then(|p| p.offer.clone())
            .context("首次使用请提供已有的 --pairing 文件和 --fingerprint")?
    };
    let disk = Arc::new(DiskState {
        key: key.to_owned(),
        path,
        pin: pin.into(),
        offer,
        legacy_directory: legacy_directory.clone(),
    });
    let options = DirectoryOptions {
        legacy_directory,
        checkpoint: Some(disk.clone()),
    };
    let (client, mark) = if let Some(link) = &link {
        NativeClient::from_device_link(
            link,
            &secret[..],
            previous.as_ref().map(|p| (p.pin.as_str(), &p.mark)),
            client_id,
        )
        .await?
    } else {
        NativeClient::paired_with_directory(
            disk.offer.as_bytes(),
            pin,
            &secret[..],
            previous.as_ref().map(|p| &p.mark),
            client_id,
            uri,
            options,
        )
        .await?
    };
    disk.persist(mark)?;
    drop(input);
    Ok(client)
}
