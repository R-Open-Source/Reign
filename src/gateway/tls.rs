// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use crate::{config::Config, db::Db};
use anyhow::{Result, ensure};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use route::{CertificateDer, Identity, PrivateKeyDer, RootCertStore};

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
        self.issue_leaf(name, client, !client)
    }
    pub fn directory(&self) -> Result<Identity> {
        self.issue_leaf("directory.route.invalid", false, false)
    }
    fn issue_leaf(&self, name: &str, client: bool, add_route_name: bool) -> Result<Identity> {
        let key = KeyPair::generate()?;
        let mut names = vec![name.to_owned()];
        if add_route_name && name != "route.reign.invalid" {
            names.push("route.reign.invalid".into())
        }
        let mut p = CertificateParams::new(names)?;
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

    // Native clients pin this root before sending login credentials. The
    // stable account issuer is separate from the dial address and pin.
    pub async fn public(cfg: &Config, db: &Db) -> Result<Self> {
        let issuer = cfg.issuer.clone();
        let key = KeyPair::generate()?;
        let fresh = zeroize::Zeroizing::new(key.serialize_der());
        let certificate = Self::new(key, "Reign Route Root")?.cert;
        let mut tx = db.pool.begin().await?;
        let fresh=sqlx::query("INSERT INTO server_identity(id,issuer,ca_pkcs8,ca_der) VALUES(1,$1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(issuer).bind(fresh.as_slice()).bind(certificate.as_ref()).execute(&mut *tx).await?;
        if fresh.rows_affected() == 1 {
            sqlx::raw_sql(
                "DELETE FROM grants;DELETE FROM codes;DELETE FROM devices;DELETE FROM sessions;",
            )
            .execute(&mut *tx)
            .await?;
        }
        let (saved, key, root): (String, Vec<u8>, Vec<u8>) =
            sqlx::query_as("SELECT issuer,ca_pkcs8,ca_der FROM server_identity WHERE id=1")
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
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
    #[test]
    fn leaf_renewal_preserves_the_issuer_anchor() -> Result<()> {
        let ca = Authority::new(KeyPair::generate()?, "reign")?;
        let a = ca.issue("localhost", false)?;
        let b = ca.issue("localhost", false)?;
        assert_ne!(a.chain[0], b.chain[0]);
        assert_eq!(ca.trust()?.len(), 1);
        Ok(())
    }
}
