use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use reign_package::*;
use ring::{rand::SystemRandom, signature::Ed25519KeyPair};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(version, about = "Reign 发布工具，仅在可信发布机上使用")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// 只校验 service.toml 和 clients.toml，无需签名密钥或已编译程序
    Check {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// 创建发布私钥并显示用于配置 Reign 的公钥
    Keygen {
        #[arg(long)]
        key: PathBuf,
    },
    /// 从清单和已编译程序构建签名包
    Pack {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        binary: PathBuf,
        #[arg(long)]
        target: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// 将同一发布者的签名包编入带版本和过期时间的目录
    Catalog {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        sequence: u64,
        #[arg(long)]
        expires_at: i64,
        #[arg(long)]
        out: PathBuf,
        #[arg(required = true)]
        packages: Vec<PathBuf>,
    },
}
fn signing_key(path: &Path) -> Result<Ed25519KeyPair> {
    Ed25519KeyPair::from_pkcs8(&fs::read(path)?)
        .map_err(|_| anyhow::anyhow!("无效的 Ed25519 PKCS#8 签名密钥"))
}
fn write(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, if private { 0o600 } else { 0o644 });
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn main() -> Result<()> {
    match Cli::parse().command {
        Command::Check { dir } => {
            let (m, clients) = check_manifests(
                &fs::read(dir.join("service.toml"))?,
                &fs::read(dir.join("clients.toml"))?,
            )?;
            println!(
                "{} {} · 清单 v{} · {} 个操作 · {} 个客户端 · {} 项配置",
                m.service_id,
                m.release,
                m.manifest_version,
                m.operations.len(),
                clients.len(),
                m.config.len()
            );
        }
        Command::Keygen { key } => {
            let bytes = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .map_err(|_| anyhow::anyhow!("无法生成签名密钥"))?;
            write(&key, bytes.as_ref(), true)?;
            println!("{}", public(&signing_key(&key)?));
        }
        Command::Pack {
            key,
            dir,
            binary,
            target,
            out,
        } => {
            let data = pack(
                &signing_key(&key)?,
                &target,
                &fs::read(dir.join("service.toml"))?,
                &fs::read(dir.join("clients.toml"))?,
                &fs::read(binary)?,
            )?;
            write(&out, &data, false)?;
            println!("{}  {}", hash(&data), out.display());
        }
        Command::Catalog {
            key,
            sequence,
            expires_at,
            out,
            packages,
        } => {
            let key = signing_key(&key)?;
            let mut releases = vec![];
            for path in packages {
                let file = path
                    .file_name()
                    .and_then(|v| v.to_str())
                    .context("无效文件名")?
                    .to_owned();
                let data = fs::read(path)?;
                let d = unpack(&data, &[public(&key)])?.info;
                releases.push(Entry {
                    id: d.manifest.service_id,
                    name: d.manifest.name,
                    release: d.manifest.release,
                    platform: d.platform,
                    file,
                    sha256: d.digest,
                    length: data.len() as u64,
                });
            }
            write(
                &out,
                &Catalog {
                    sequence,
                    expires_at,
                    releases,
                }
                .encode(&key)?,
                false,
            )?;
        }
    }
    Ok(())
}
