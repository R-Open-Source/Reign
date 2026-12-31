// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use route::address::{AddressKind, parse_address};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

const PAYLOAD: &str = "#reign-v1=";
const PIN: &str = "&sha256=";
const MAX_LINK: usize = 2300;

/// Text to give to the administrator. Never encode the secret half of the key.
pub fn device_public_key(public: &[u8; 32]) -> String {
    B64.encode(public)
}

/// Same binding for the existing pairing files and compact QR representation.
pub fn pairing_fingerprint(
    ca: &[u8],
    issuer: &[u8; 32],
    id: &str,
    directory: Option<&str>,
) -> String {
    let mut hash = Sha256::new();
    if let Some(uri) = directory {
        hash.update(b"reign-route-v2\0");
        hash.update(Sha256::digest(uri.as_bytes()));
    } else {
        hash.update(b"reign-route-v1\0");
    }
    format!(
        "{:x}",
        hash.chain_update(Sha256::digest(ca))
            .chain_update(issuer)
            .chain_update(id.as_bytes())
            .finalize()
    )
}

/// Offline, recipient-bound encrypted Route address with public trust material.
/// Parsing verifies structure and consistency, not the source of the QR. Only
/// accept a code directly from the trusted operator. Route verifies and opens
/// the envelope with the device's own key before any network connection.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceLink {
    address: String,
    id: String,
    issuer: String,
    ca: String,
    pin: String,
}

impl DeviceLink {
    pub fn new(address: &str, id: &str, issuer: &[u8; 32], ca: &[u8]) -> Result<Self> {
        ensure!(
            address.len() <= MAX_LINK && !ca.is_empty() && ca.len() <= MAX_LINK && id.len() <= 64,
            "设备链接长度无效"
        );
        ensure!(
            matches!(parse_address(address), Ok(AddressKind::Encrypted))
                && matches!(parse_address(&format!("route://id/{id}")), Ok(AddressKind::Id { id: value }) if value == id),
            "设备链接需要有效的 Route 密文和入口 ID"
        );
        let link = Self {
            address: address.into(),
            id: id.into(),
            issuer: B64.encode(issuer),
            ca: B64.encode(ca),
            pin: pairing_fingerprint(ca, issuer, id, None),
        };
        ensure!(
            link.to_string().len() <= MAX_LINK,
            "设备配置过大，请使用配对文件"
        );
        Ok(link)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// Pairing fingerprint, distinct from the direct root fingerprint.
    pub fn fingerprint(&self) -> &str {
        &self.pin
    }

    /// Format 1 for the existing offline pairing and persistence API.
    pub fn pairing_file(&self) -> String {
        serde_json::json!({
            "format":1, "id":self.id, "issuer_public":self.issuer,
            "ca_der":self.ca, "address":self.address,
        })
        .to_string()
    }
}

impl fmt::Display for DeviceLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}{PAYLOAD}{}.{}.{}{PIN}{}",
            self.address, self.id, self.issuer, self.ca, self.pin
        )
    }
}

impl FromStr for DeviceLink {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_LINK && raw.is_ascii(),
            "设备链接长度或编码无效"
        );
        let (address, data) = raw.split_once(PAYLOAD).context("缺少设备配对信息")?;
        let (fields, pin) = data.split_once(PIN).context("缺少设备配对指纹")?;
        let mut fields = fields.split('.');
        let (Some(id), Some(issuer), Some(ca), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            anyhow::bail!("设备配对信息格式错误");
        };
        let key: [u8; 32] = B64
            .decode(issuer)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("设备签发公钥无效"))?;
        let link = Self::new(address, id, &key, &B64.decode(ca)?)?;
        ensure!(
            pin == link.pin && raw == link.to_string(),
            "设备配对信息不一致"
        );
        Ok(link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_unbound_or_mixed_links() {
        let payload = format!(
            "#reign-v1=7KMP4WQ8NX2B9RDF.{}.eQ&sha256={}",
            B64.encode([1; 32]),
            "a".repeat(64)
        );
        for bad in [
            format!("route://host{payload}"),
            format!("route://id/7KMP4WQ8NX2B9RDF{payload}"),
            format!("route://enc/v1/a{payload}"),
            format!("route://enc/v1/a{payload}{payload}"),
            "a".repeat(MAX_LINK + 1),
        ] {
            assert!(bad.parse::<DeviceLink>().is_err());
        }
    }
}
