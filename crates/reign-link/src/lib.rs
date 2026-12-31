// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Operator-distributed Reign links. The fragment belongs to the application,
//! never to the Route endpoint, DNS lookup, account identity or credentials.
use anyhow::{Context, Result, ensure};
use route::address::{AddressKind, parse_address};
use std::{fmt, str::FromStr};
mod device;
pub use device::{DeviceLink, device_public_key, pairing_fingerprint};

/// The only two formats accepted by a Reign account scanner. A plain
/// endpoint still requires the separate manual verification flow.
#[derive(Clone, PartialEq, Eq)]
pub enum ConnectionLink {
    Direct(ServerLink),
    Device(DeviceLink),
}

impl FromStr for ConnectionLink {
    type Err = anyhow::Error;
    fn from_str(raw: &str) -> Result<Self> {
        if raw.starts_with("route://enc/") {
            Ok(Self::Device(raw.parse()?))
        } else {
            Ok(Self::Direct(raw.parse()?))
        }
    }
}

const PREFIX: &str = "#sha256=";

/// A typed, public server address and an expected SHA-256 root fingerprint.
/// Parsing does not authenticate the source. Show the destination and obtain
/// confirmation before connecting to a link from a scanner or another app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerLink {
    address: String,
    fingerprint: String,
}

/// Validate and canonicalize a bare direct URI with the actual Route runtime.
pub fn direct_address(raw: &str) -> Result<String> {
    ensure!(
        raw.len() <= 512 && raw.is_ascii() && !raw.contains(['#', '?']),
        "需要不含参数的 Route 直连地址"
    );
    let AddressKind::Direct { host, port } = parse_address(raw).context("无效的 Route 直连地址")?
    else {
        anyhow::bail!("服务器链接只支持 Route 直连地址");
    };
    Ok(if host.contains(':') {
        format!("route://[{host}]:{port}")
    } else {
        format!("route://{host}:{port}")
    })
}

impl ServerLink {
    /// Build from an operator-approved direct endpoint and an independently
    /// obtained root fingerprint. Never use the unverified peer as the source.
    pub fn new(address: &str, fingerprint: &str) -> Result<Self> {
        ensure!(
            fingerprint.len() == 64 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit()),
            "服务器链接需要完整的 64 位 SHA-256 指纹"
        );
        Ok(Self {
            address: direct_address(address)?,
            fingerprint: fingerprint.to_ascii_lowercase(),
        })
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl FromStr for ServerLink {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        ensure!(raw.len() <= 512, "服务器链接过长");
        let (address, fingerprint) = raw.split_once(PREFIX).context("服务器链接缺少指纹")?;
        Self::new(address, fingerprint)
    }
}

impl fmt::Display for ServerLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{PREFIX}{}", self.address, self.fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_and_paste_are_identical() {
        let pin = "a09F".repeat(16);
        for (raw, endpoint) in [
            ("route://Example.org", "route://example.org:8788"),
            ("route://192.0.2.1:8899", "route://192.0.2.1:8899"),
            ("route://[2001:db8::1]", "route://[2001:db8::1]:8788"),
        ] {
            let link = format!("{raw}#sha256={pin}").parse::<ServerLink>().unwrap();
            assert_eq!(link.address(), endpoint);
            assert_eq!(link.fingerprint(), pin.to_ascii_lowercase());
            assert_eq!(link.to_string().parse::<ServerLink>().unwrap(), link);
            assert!(parse_address(&link.to_string()).is_err());
        }
    }

    #[test]
    fn malformed_input_never_becomes_a_dial_target() {
        let pin = "ab".repeat(32);
        for address in [
            "http://host",
            " route://host",
            "route://host\n",
            "route://name@host",
            "route://host:0",
            "route://0.0.0.0",
            "route://host/",
            "route://host#",
            "route://enc/no",
            "route://id/no",
            "route://host?pin=abc",
            "route://host#sha256=unknown",
            "route://%68ost",
            "route://host\\evil",
        ] {
            let text = format!("{address}#sha256={pin}");
            assert!(text.parse::<ServerLink>().is_err(), "{address:?}");
        }
        for part in [
            String::new(),
            format!("#pin={pin}"),
            format!("?sha256={pin}"),
            format!("#sha256={pin} "),
            format!("#sha256={pin}\n"),
            format!("#sha256={pin}&user=x"),
            format!("#sha256={pin}#sha256={pin}"),
            format!("#sha256={}", "g".repeat(64)),
            format!("#sha256={}", &pin[..63]),
            format!("#sha256={pin}a"),
            format!("#sha256={}", "a".repeat(600)),
        ] {
            assert!(format!("route://host{part}").parse::<ServerLink>().is_err());
        }
    }
}
