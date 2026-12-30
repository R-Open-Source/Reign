// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Signed endpoint discovery. The directory connection has its own certificate
//! name, credential namespace and method. It never receives an account token.
use route::{
    Code, Codec, ConnectError, ConnectResult, Credentials, Mode, Open, Paths, Protection,
    RootCertStore,
    address::{AddressBook, AddressClient, EndpointDirectory, KeyId, VersionMark},
};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

/// Persist a verified version before the runtime can open a business connection.
/// Implementations must not replace newer versions or same-version revocations.
#[route::async_trait]
pub trait DirectoryCheckpoint: Send + Sync {
    async fn save(&self, mark: VersionMark) -> anyhow::Result<()>;
}

#[derive(Default)]
pub struct DirectoryOptions {
    /// Only for migrating format-1 files. Provision this URI independently.
    pub legacy_directory: Option<String>,
    pub checkpoint: Option<Arc<dyn DirectoryCheckpoint>>,
}

pub(crate) struct OnlineDirectory {
    pub uri: String,
    pub roots: RootCertStore,
    pub id: String,
    pub device: KeyId,
    pub book: AddressBook,
    pub checkpoint: Option<Arc<dyn DirectoryCheckpoint>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    id: String,
    address: String,
}

impl OnlineDirectory {
    async fn fetch(&self) -> ConnectResult<String> {
        let mut directory = AddressClient::new(self.roots.clone());
        directory.settings.paths = Paths::TcpTls;
        directory.settings.limits.channels_max = 1;
        directory.settings.limits.frame_max = 4096;
        directory.settings.assembly_bytes = 4096;
        directory.direct_server_name = Some("directory.route.invalid".into());
        let c = directory
            .connect(
                &self.uri,
                Credentials::new("route-directory-v1", self.device.to_vec()),
            )
            .await?;
        let request = Open::new(
            "directory",
            1,
            "resolve",
            Mode::Unary,
            Codec::Json,
            Protection::Transport,
            4000,
        );
        let data = c
            .unary(request, serde_json::json!({"id":self.id}).to_string())
            .await;
        c.close();
        let data = data?;
        if data.len() > 4096 {
            return Err(ConnectError::Security);
        }
        let reply: Reply = serde_json::from_slice(&data).map_err(|_| ConnectError::Security)?;
        if reply.id != self.id {
            return Err(ConnectError::Security);
        }
        Ok(reply.address)
    }

    pub(crate) async fn refresh(&self) -> ConnectResult<(String, VersionMark)> {
        let encrypted = timeout(Duration::from_secs(5), self.fetch())
            .await
            .map_err(|_| ConnectError::Timeout)??;
        // Verify before any disk write. The native dialer independently checks
        // again before AUTH, including concurrent version and key revocations.
        let mark = self.book.install(&self.id, &encrypted).await?;
        Ok((encrypted, mark))
    }
}

#[route::async_trait]
impl EndpointDirectory for OnlineDirectory {
    async fn lookup(&self, id: &str) -> ConnectResult<String> {
        if id != self.id {
            return Err(ConnectError::Security);
        }
        let (encrypted, mark) = self.refresh().await?;
        if let Some(store) = &self.checkpoint {
            store
                .save(mark)
                .await
                .map_err(|_| ConnectError::Route(Code::Conflict))?;
        }
        Ok(encrypted)
    }
}
