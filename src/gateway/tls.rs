// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use crate::{config::Config, db::Db};
use anyhow::{Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use route::{CertificateDer, Identity, PrivateKeyDer, RootCertStore};
use rusqlite::{OptionalExtension, params};

pub struct Authority {
    pub cert: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}
impl Authority {
    pub fn new(key: KeyPair, name: &str) -> Result<Self> {
        let mut params = CertificateParams::new(Vec::new())?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.self_signed(&key)?.der().clone();
        Ok(Self {
            cert,
            issuer: Issuer::new(params, key),
        })
    }
    pub fn trust(&self) -> Result<RootCertStore> {
        let mut store = RootCertStore::empty();
        store.add(self.cert.clone())?;
        Ok(store)
    }
    pub fn issue(&self, name: &str, client: bool) -> Result<Identity> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(vec![name.into()])?;
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, name);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![if client {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::minutes(5);
        p.not_after = now + time::Duration::days(365);
        let leaf = p.signed_by(&key, &self.issuer)?;
        Ok(Identity {
            chain: vec![leaf.der().clone()],
            key: PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        })
    }

    // Only the trust root persists across restarts. It is delivered by the verified
    // OAuth issuer, never by a peer, invitation or user-provided Route URI.
    pub async fn public(cfg: &Config, db: &Db) -> Result<Self> {
        let issuer = cfg.issuer.clone();
        let key = KeyPair::generate()?;
        let fresh = zeroize::Zeroizing::new(key.serialize_der());
        let certificate = Self::new(key, "Reign Route Root")?.cert;
        let (saved, key, root): (String, Vec<u8>, Vec<u8>) = db
            .write(move |tx| {
                let row = tx.query_row(
                    "SELECT issuer,ca_pkcs8,ca_der FROM server_identity WHERE id=1", [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                ).optional()?;
                if let Some(row) = row {
                    return Ok(row);
                }
                tx.execute(
                    "INSERT INTO server_identity(id,issuer,ca_pkcs8,ca_der) VALUES(1,?1,?2,?3)",
                    params![issuer, fresh.as_slice(), certificate.as_ref()],
                )?;
                // Upgrading v1 invalidates grants that did not have a Route audience.
                tx.execute_batch(
                    "DELETE FROM grants; DELETE FROM codes; DELETE FROM devices; DELETE FROM sessions;"
                )?;
                Ok((issuer, fresh.to_vec(), certificate.to_vec()))
            })
            .await.map_err(crate::cli_error)?;
        let key = zeroize::Zeroizing::new(key);
        ensure!(
            saved == cfg.issuer,
            "账号库已绑定其他 issuer。请恢复原来的公开地址"
        );
        let mut authority = Self::new(KeyPair::try_from(key.as_slice())?, "Reign Route Root")?;
        authority.cert = root.into();
        authority.trust()?;
        Ok(authority)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn public_root_is_stable_and_bound_to_the_original_issuer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Db::open(&dir.path().join("accounts.db"))?;
        let mut config: Config = toml::from_str(include_str!("../../reign.toml"))?;
        let a = Authority::public(&config, &db).await?;
        let b = Authority::public(&config, &db).await?;
        assert_eq!(a.cert, b.cert);
        config.issuer = "https://other.invalid".into();
        assert!(Authority::public(&config, &db).await.is_err());
        Ok(())
    }
}
