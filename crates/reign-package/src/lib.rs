//! Signed, immutable service releases. No installer hooks or archive extraction.
mod resources;
pub use resources::*;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read, Write},
};
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};

pub const MAX_PACKAGE: usize = 96 * 1024 * 1024;
pub const MAX_CATALOG: usize = 1024 * 1024;
const PACKAGE: &[u8; 8] = b"REIGNPK1";
const INDEX: &[u8; 8] = b"REIGNCT1";
const MAX_PROGRAM: u64 = 160 * 1024 * 1024;

pub fn platform() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        a => a,
    };
    format!("{}-{arch}", std::env::consts::OS)
}

pub fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn public(key: &Ed25519KeyPair) -> String {
    B64.encode(key.public_key().as_ref())
}
pub fn valid_key(key: &str) -> bool {
    B64.decode(key).is_ok_and(|v| v.len() == 32)
}
pub fn valid_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn valid_name(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub device_flow: bool,
    /// Only for trusted first-party apps with an embedded Reign UI.
    #[serde(default)]
    pub native_login: bool,
    pub scopes: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub id: String,
    pub label: String,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Operation {
    pub name: String,
    pub scope: String,
    pub mode: String,
    pub codec: String,
    pub protection: String,
    pub retry: String,
    pub deadline_ms: u32,
    /// Disclose the gateway-observed UDP socket only for this approved RPC.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub udp_source: bool,
    #[serde(default)]
    pub request_max: u32,
    #[serde(default)]
    pub response_max: u32,
    #[serde(default)]
    pub message_max: u32,
    #[serde(default)]
    pub idle_ms: u32,
    #[serde(default)]
    pub lifetime_ms: u32,
    #[serde(default)]
    pub bytes_per_second: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub manifest_version: u16,
    pub app_id: String,
    pub service_id: String,
    pub name: String,
    pub release: Version,
    pub kind: String,
    pub route_major: u16,
    pub api_major: u16,
    pub storage: Storage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<Database>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logging: Option<Logging>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<Audit>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub config: BTreeMap<String, Setting>,
    pub isolation: String,
    pub min_reign: Version,
    pub data_version: u32,
    #[serde(default)]
    pub migrate_from: Vec<u32>,
    pub capabilities: Vec<Capability>,
    pub operations: Vec<Operation>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Clients {
    clients: Vec<Client>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Description {
    pub manifest: Manifest,
    pub clients: Vec<Client>,
    pub platform: String,
    pub publisher: String,
    pub digest: String,
    pub manifest_sha256: String,
    pub executable_sha256: String,
    pub package_bytes: u64,
    pub requires_loader: bool,
}
impl Description {
    pub fn id(&self) -> &str {
        &self.manifest.service_id
    }
    fn validate(&self) -> Result<()> {
        ensure!(
            matches!(
                self.platform.as_str(),
                "linux-amd64" | "linux-arm64" | "macos-arm64" | "macos-amd64"
            ),
            "目标平台无效"
        );
        self.manifest.validate_clients(&self.clients)
    }
}

/// Validate the two signed inputs without a binary or signing key. This never
/// grants trust, checks the payload or approves an installation.
pub fn check_manifests(manifest: &[u8], client_file: &[u8]) -> Result<(Manifest, Vec<Client>)> {
    let (manifest, clients) = parse_manifests(manifest, client_file)?;
    manifest.validate_clients(&clients)?;
    Ok((manifest, clients))
}
fn parse_manifests(manifest: &[u8], client_file: &[u8]) -> Result<(Manifest, Vec<Client>)> {
    ensure!(
        manifest.len() <= 65536 && client_file.len() <= 65536,
        "清单大小超过 64 KiB"
    );
    let clients: Clients = toml::from_str(std::str::from_utf8(client_file)?)
        .map_err(|_| anyhow::anyhow!("客户端清单无法解析"))?;
    let manifest = toml::from_str(std::str::from_utf8(manifest)?)
        .map_err(|_| anyhow::anyhow!("服务清单无法解析"))?;
    Ok((manifest, clients.clients))
}
impl Manifest {
    fn validate_clients(&self, clients: &[Client]) -> Result<()> {
        let m = self;
        let id = m.service_id.as_str();
        ensure!(
            valid_id(id)
                && valid_id(&m.app_id)
                && ![id, &m.app_id]
                    .iter()
                    .any(|s| matches!(*s, "core" | "route" | "reign")),
            "服务或应用 ID 无效"
        );
        ensure!(
            m.manifest_version == 3 && m.route_major == 1 && m.api_major > 0 && m.kind == "service",
            "请改造为清单 v3、Route/1 和受管 PostgreSQL 服务"
        );
        ensure!(
            valid_name(&m.name) && m.isolation == "personal" && m.data_version > 0,
            "仅支持个人空间的受管服务"
        );
        m.validate_resources()?;
        let mut caps = BTreeSet::new();
        ensure!(
            (1..=64).contains(&m.capabilities.len()) && (1..=128).contains(&m.operations.len()),
            "清单缺少权限或操作，或条目过多"
        );
        for cap in &m.capabilities {
            ensure!(
                valid_id(&cap.id)
                    && valid_name(&cap.label)
                    && caps.insert(format!("{id}:{}", cap.id)),
                "权限重复或无效"
            );
        }
        let mut names = BTreeSet::new();
        for op in &m.operations {
            ensure!(
                op.name.len() <= 128
                    && op.name.split('.').all(valid_id)
                    && names.insert(&op.name)
                    && caps.contains(&op.scope),
                "操作名称或权限无效"
            );
            ensure!(
                matches!(op.protection.as_str(), "transport" | "end_to_end")
                    && matches!(op.codec.as_str(), "json" | "cbor" | "bytes")
                    && (1..=60000).contains(&op.deadline_ms),
                "操作保护级别、编码或时限无效"
            );
            ensure!(
                !op.udp_source
                    || (op.mode == "unary" && op.protection == "transport" && op.retry == "never"),
                "UDP 来源仅可用于不重试的传输保护短调用"
            );
            if op.mode == "unary" {
                ensure!(
                    [op.request_max, op.response_max]
                        .iter()
                        .all(|n| (1..=8 * 1024 * 1024).contains(n))
                        && matches!(op.retry.as_str(), "safe" | "keyed" | "never"),
                    "短调用限额或重试策略无效"
                );
            } else {
                ensure!(
                    matches!(op.mode.as_str(), "server_stream" | "client_stream" | "bidi")
                        && op.retry == "never"
                        && (1..=8 * 1024 * 1024).contains(&op.message_max)
                        && op.idle_ms > 0
                        && op.lifetime_ms >= op.idle_ms
                        && op.bytes_per_second > 0,
                    "流模式、限额或重试策略无效"
                );
            }
        }
        ensure!((1..=32).contains(&clients.len()), "需登记 1 至 32 个客户端");
        let mut ids = BTreeSet::new();
        for c in clients {
            ensure!(
                ids.insert(&c.id)
                    && valid_id(&c.id)
                    && valid_name(&c.name)
                    && !c.scopes.is_empty()
                    && c.scopes
                        .iter()
                        .all(|s| matches!(s.as_str(), "profile" | "offline_access")
                            || caps.contains(s)),
                "包内客户端重复或越权"
            );
            c.validate()?;
        }
        Ok(())
    }
}
pub struct Package {
    pub info: Description,
    pub executable: Vec<u8>,
}
fn verify<'a>(
    bytes: &'a [u8],
    magic: &[u8; 8],
    keys: &[String],
    max: usize,
) -> Result<(&'a [u8], String)> {
    ensure!(!keys.is_empty(), "尚未配置可信发布公钥");
    ensure!(
        (73..=max).contains(&bytes.len()) && bytes.starts_with(magic),
        "签名文件格式或大小无效"
    );
    let (data, sig) = bytes.split_at(bytes.len() - 64);
    for key in keys {
        if let Ok(raw) = B64.decode(key)
            && signature::UnparsedPublicKey::new(&signature::ED25519, raw)
                .verify(data, sig)
                .is_ok()
        {
            return Ok((&data[8..], key.clone()));
        }
    }
    bail!("签名无效或发布者未获信任")
}
fn sign(magic: &[u8; 8], payload: &[u8], key: &Ed25519KeyPair) -> Vec<u8> {
    let mut bytes = Vec::from(magic.as_slice());
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(key.sign(&bytes).as_ref());
    bytes
}

// Inspect the signed bytes before a maintainer or an administrator approves
// the package. Never try to execute an unknown file to discover its platform.
fn inspect_program(target: &str, bytes: &[u8]) -> Result<bool> {
    use object::{Architecture, File, Object, ObjectKind, read::elf::ProgramHeader};
    let file = File::parse(bytes).context("入口必须是可执行文件")?;
    ensure!(
        file.is_little_endian()
            && file.is_64()
            && matches!(file.kind(), ObjectKind::Executable | ObjectKind::Dynamic),
        "入口文件格式不兼容"
    );
    let cpu = match file.architecture() {
        Architecture::X86_64 => "amd64",
        Architecture::Aarch64 => "arm64",
        _ => bail!("入口 CPU 类型不支持"),
    };
    let (os, requires_loader) = match &file {
        File::Elf64(elf) => {
            ensure!(file.entry() != 0, "缺少 Linux 入口地址");
            let dynamic = elf
                .elf_program_headers()
                .iter()
                .any(|p| p.p_type(elf.endian()) == object::elf::PT_INTERP);
            ("linux", dynamic)
        }
        File::MachO64(_) if file.kind() == ObjectKind::Executable => ("macos", false),
        _ => bail!("入口格式不受支持"),
    };
    ensure!(target == format!("{os}-{cpu}"), "入口与目标平台不符");
    Ok(requires_loader)
}

pub fn unpack(bytes: &[u8], keys: &[String]) -> Result<Package> {
    let (payload, publisher) = verify(bytes, PACKAGE, keys, MAX_PACKAGE)?;
    let mut archive = ZipArchive::new(Cursor::new(payload))?;
    ensure!(archive.len() == 4, "服务包条目不完整或包含额外文件");
    let mut files = BTreeMap::new();
    for i in 0..archive.len() {
        let mut file = archive.by_index(i)?;
        // Only read four known entries. Never use an archive path on the filesystem.
        let name = std::str::from_utf8(file.name_raw())?.to_owned();
        let max = match name.as_str() {
            "service.toml" | "clients.toml" => 64 * 1024,
            "platform" => 64,
            "bin/server" => MAX_PROGRAM,
            _ => bail!("未声明的文件"),
        };
        ensure!(
            file.is_file() && !file.is_symlink() && file.size() > 0 && file.size() <= max,
            "服务包条目异常"
        );
        let mut data = Vec::new();
        file.by_ref().take(max + 1).read_to_end(&mut data)?;
        ensure!(
            data.len() as u64 == file.size() && files.insert(name, data).is_none(),
            "服务包条目重复或损坏"
        );
    }
    let manifest = files.remove("service.toml").context("缺少 service.toml")?;
    let client_file = files.remove("clients.toml").context("缺少 clients.toml")?;
    let executable = files.remove("bin/server").context("缺少 bin/server")?;
    let platform = String::from_utf8(files.remove("platform").context("缺少平台信息")?)?;
    let (parsed, clients) = parse_manifests(&manifest, &client_file)?;
    let info = Description {
        manifest: parsed,
        clients,
        requires_loader: inspect_program(&platform, &executable)?,
        package_bytes: bytes.len() as u64,
        platform,
        publisher,
        digest: hash(bytes),
        manifest_sha256: hash(&manifest),
        executable_sha256: hash(&executable),
    };
    info.validate()?;
    Ok(Package { info, executable })
}

pub fn pack(
    key: &Ed25519KeyPair,
    target: &str,
    manifest: &[u8],
    clients: &[u8],
    binary: &[u8],
) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, content) in [
        ("service.toml", manifest),
        ("clients.toml", clients),
        ("bin/server", binary),
        ("platform", target.as_bytes()),
    ] {
        zip.start_file(
            name,
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated),
        )?;
        zip.write_all(content)?;
    }
    let bytes = sign(PACKAGE, &zip.finish()?.into_inner(), key);
    unpack(&bytes, &[public(key)])?;
    Ok(bytes)
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub release: Version,
    pub platform: String,
    pub file: String,
    pub sha256: String,
    pub length: u64,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub sequence: u64,
    pub expires_at: i64,
    pub releases: Vec<Entry>,
}
impl Catalog {
    pub fn encode(&self, key: &Ed25519KeyPair) -> Result<Vec<u8>> {
        let bytes = sign(INDEX, &serde_json::to_vec(self)?, key);
        Self::decode(&bytes, &[public(key)])?;
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8], keys: &[String]) -> Result<Self> {
        let (payload, _) = verify(bytes, INDEX, keys, MAX_CATALOG)?;
        let c: Self = serde_json::from_slice(payload)?;
        let mut unique = BTreeSet::new();
        let mut filenames = BTreeSet::new();
        ensure!(
            c.sequence > 0 && c.releases.len() <= 1024,
            "目录版本或大小无效"
        );
        for e in &c.releases {
            ensure!(
                valid_id(&e.id)
                    && valid_name(&e.name)
                    && unique.insert((&e.id, &e.platform, &e.release))
                    && filenames.insert(&e.file)
                    && matches!(
                        e.platform.as_str(),
                        "linux-amd64" | "linux-arm64" | "macos-arm64" | "macos-amd64"
                    )
                    && e.file.ends_with(".reign")
                    && e.file.len() <= 200
                    && e.file
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
                    && e.sha256.len() == 64
                    && e.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    && (73..=MAX_PACKAGE as u64).contains(&e.length),
                "目录条目无效"
            );
        }
        Ok(c)
    }
}

use url::Url;
fn valid_redirect(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    // Reject URL normalization tricks (backslashes, dot segments, alternative IP notation).
    if url.as_str() != raw
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
    {
        return None;
    }
    match (url.scheme(), url.host_str()) {
        ("https", Some(_)) | ("http", Some("127.0.0.1" | "[::1]")) => Some(url),
        _ => None,
    }
}

impl Client {
    pub fn permits_redirect(&self, raw: &str) -> bool {
        let Some(mut url) = valid_redirect(raw) else {
            return false;
        };
        if url.scheme() == "http" {
            if url.port() == Some(0) {
                return false;
            }
            // Only the port varies, and only for literal loopback addresses.
            let _ = url.set_port(None);
        }
        self.redirect_uris.iter().any(|uri| uri == url.as_str())
    }
}

impl Client {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_id(&self.id) && valid_name(&self.name),
            "客户端 ID 或名称非法"
        );
        ensure!(
            self.native_login || self.device_flow || !self.redirect_uris.is_empty(),
            "未配置登录方式"
        );
        ensure!(
            self.redirect_uris.len() <= 32
                && self.redirect_uris.iter().all(|u| valid_redirect(u)
                    .is_some_and(|u| u.scheme() == "https" || u.port().is_none())),
            "回调地址无效"
        );
        ensure!(
            (1..=64).contains(&self.scopes.len())
                && self.scopes.iter().collect::<BTreeSet<_>>().len() == self.scopes.len()
                && self.scopes.iter().all(|s| matches!(s.as_str(),"profile"|"offline_access")
                    || matches!(s.split_once(':'),Some((id,cap)) if valid_id(id)&&valid_id(cap))),
            "客户端权限无效或重复"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Ed25519KeyPair {
        let doc = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
    }

    fn example() -> Description {
        let clients: Clients =
            toml::from_str(include_str!("../../../examples/relay-lab/clients.toml")).unwrap();
        Description {
            clients: clients.clients,
            manifest: toml::from_str(include_str!("../../../examples/relay-lab/service.toml"))
                .unwrap(),
            platform: platform(),
            publisher: public(&key()),
            digest: hash(b"package"),
            manifest_sha256: hash(b"manifest"),
            executable_sha256: hash(b"program"),
            package_bytes: 256,
            requires_loader: false,
        }
    }

    #[test]
    fn policy_is_scoped_versioned_and_bounded() {
        let base = example();
        base.validate().unwrap();
        let mut d = base.clone();
        d.manifest.service_id = "core".into();
        assert!(d.validate().is_err());
        let mut d = base.clone();
        d.manifest.operations[0].scope = "other:read".into();
        assert!(d.validate().is_err());
        let mut d = base.clone();
        d.clients[0].scopes.push("other:read".into());
        assert!(d.validate().is_err());
        let mut d = base.clone();
        d.clients[0]
            .redirect_uris
            .push("http://remote.invalid/callback".into());
        assert!(d.validate().is_err());
        let mut d = base.clone();
        d.manifest.operations[0].request_max = 0;
        assert!(d.validate().is_err());
        let mut d = base.clone();
        d.manifest.operations[2].retry = "safe".into();
        assert!(d.validate().is_err());
        let mut d = base;
        d.manifest.operations[0].protection = "plaintext".into();
        assert!(d.validate().is_err());
    }

    #[test]
    fn udp_source_is_an_explicit_non_retryable_unary_permission() {
        let mut d = example();
        let before = d.manifest.operations.clone();
        assert!(before.iter().all(|o| !o.udp_source));
        assert!(
            !serde_json::to_string(&before)
                .unwrap()
                .contains("udp_source")
        );
        let index = before.iter().position(|op| op.mode == "unary").unwrap();
        let op = &mut d.manifest.operations[index];
        op.udp_source = true;
        op.retry = "never".into();
        d.validate().unwrap();
        assert!(before != d.manifest.operations);
        d.manifest.operations[index].retry = "safe".into();
        assert!(d.validate().is_err());
        d.manifest.operations[index].retry = "never".into();
        d.manifest.operations[index].protection = "end_to_end".into();
        assert!(d.validate().is_err());
        d.manifest.operations = before;
        d.manifest
            .operations
            .iter_mut()
            .find(|op| op.mode != "unary")
            .unwrap()
            .udp_source = true;
        assert!(d.validate().is_err());
    }

    #[test]
    fn entry_must_match_the_claimed_architecture() {
        let program = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let target = platform();
        inspect_program(&target, &program).unwrap();
        let wrong = if target.ends_with("amd64") {
            "arm64"
        } else {
            "amd64"
        };
        assert!(inspect_program(&format!("{}-{wrong}", std::env::consts::OS), &program).is_err());
        assert!(inspect_program(&target, b"#!/bin/sh\nexit 0\n").is_err());
    }

    #[test]
    fn signed_archives_cannot_supply_paths_or_install_scripts() -> Result<()> {
        let signer = key();
        for bogus in [
            "../server",
            "/bin/server",
            "bin/postinstall",
            "assets/",
            "server",
        ] {
            let mut bundle = ZipWriter::new(Cursor::new(Vec::new()));
            for name in [bogus, "service.toml", "platform", "clients.toml"] {
                bundle.start_file(name, SimpleFileOptions::default())?;
                bundle.write_all(b"not executable")?;
            }
            let bytes = sign(PACKAGE, &bundle.finish()?.into_inner(), &signer);
            let Err(err) = unpack(&bytes, &[public(&signer)]) else {
                panic!("accepted {bogus}")
            };
            assert!(err.to_string().contains("未声明的文件"));
        }
        Ok(())
    }

    #[test]
    fn catalog_pins_authority_and_forbids_nonlocal_downloads() -> Result<()> {
        let signer = key();
        let mut c = Catalog {
            sequence: 1,
            expires_at: 2_000_000_000,
            releases: vec![Entry {
                id: "relay-lab".into(),
                name: "lab".into(),
                release: Version::new(1, 0, 0),
                platform: "linux-amd64".into(),
                file: "relay-lab.reign".into(),
                sha256: hash(b"lab"),
                length: 100,
            }],
        };
        let bytes = c.encode(&signer)?;
        assert!(Catalog::decode(&bytes, &[]).is_err());
        assert!(Catalog::decode(&bytes, &[public(&key())]).is_err());
        assert!(unpack(&bytes, &[public(&signer)]).is_err());
        let mut changed = bytes.clone();
        changed[22] ^= 1;
        assert!(Catalog::decode(&changed, &[public(&signer)]).is_err());
        for bad in [
            "../a.reign",
            "//other/a.reign",
            "https://bad.invalid/a.reign",
            "%2e%2e.reign",
        ] {
            c.releases[0].file = bad.into();
            assert!(c.encode(&signer).is_err());
        }
        Ok(())
    }
}
