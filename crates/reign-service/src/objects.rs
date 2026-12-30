// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Persistent objects are transferred over the instance's private Route
//! connection. No bucket key, physical path or other tenant's prefix is issued.
use crate::Connection;
use anyhow::{Context, Result, ensure};
use route::{CallLimits, Codec, Mode, Open, Protection, Stream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FILE_CHUNK: usize = 64 * 1024;
pub fn file_open() -> Open {
    Open::new(
        "core",
        1,
        "instances.files",
        Mode::Bidi,
        Codec::Bytes,
        Protection::Transport,
        15000,
    )
}
pub fn file_limits() -> CallLimits {
    CallLimits {
        message_max: FILE_CHUNK as u32,
        idle: Duration::from_secs(180),
        lifetime: Duration::from_secs(3600),
        bytes_per_second: None,
    }
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ObjectInfo {
    pub size: u64,
    pub stored_bytes: u64,
    pub codec: String,
    pub sha256: String,
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Usage {
    pub bytes: u64,
    pub stored_bytes: u64,
    pub quota: Option<u64>,
}
#[derive(Serialize, Deserialize)]
pub struct Page {
    pub keys: Vec<String>,
    pub more: bool,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObjectRequest {
    Put {
        space: String,
        key: String,
    },
    Get {
        space: String,
        key: String,
    },
    Remove {
        space: String,
        key: String,
    },
    List {
        space: String,
        after: Option<String>,
    },
    Usage,
}
fn valid(s: &str) -> bool {
    (1..=180).contains(&s.len())
        && !s.starts_with('.')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}
impl ObjectRequest {
    pub fn valid(&self) -> bool {
        match self {
            Self::Put { space, key } | Self::Get { space, key } | Self::Remove { space, key } => {
                valid(space) && valid(key)
            }
            Self::List { space, after } => valid(space) && after.as_deref().is_none_or(valid),
            Self::Usage => true,
        }
    }
}
#[derive(Clone)]
pub struct FileStore(pub(crate) Arc<OnceLock<Weak<Connection>>>);
async fn header<T: DeserializeOwned>(s: &mut Stream) -> Result<T> {
    let msg = s.recv().await?.context("missing S3 response")?;
    Ok(serde_json::from_slice(&msg)?)
}
async fn one<T: DeserializeOwned>(s: &mut Stream) -> Result<T> {
    let result = header(s).await?;
    ensure!(s.recv().await?.is_none(), "unexpected data");
    Ok(result)
}
impl FileStore {
    async fn start(&self, request: ObjectRequest) -> Result<Stream> {
        ensure!(request.valid(), "invalid object namespace or key");
        let connection = self
            .0
            .get()
            .and_then(Weak::upgrade)
            .context("use S3 in serve_with_init or a handler")?;
        let mut stream = connection.open_with(file_open(), file_limits()).await?;
        stream.send(serde_json::to_vec(&request)?).await?;
        Ok(stream)
    }
    async fn request<T: DeserializeOwned>(&self, request: ObjectRequest) -> Result<T> {
        let mut s = self.start(request).await?;
        s.finish()?;
        one(&mut s).await
    }
    /// Stream the entire object, publishing the new mapping only after a
    /// successful upload. A dropped stream must never publish a partial file.
    pub async fn put(
        &self,
        space: &str,
        key: &str,
        mut input: impl AsyncRead + Unpin,
    ) -> Result<ObjectInfo> {
        let mut s = self
            .start(ObjectRequest::Put {
                space: space.into(),
                key: key.into(),
            })
            .await?;
        let mut bytes = vec![0; FILE_CHUNK];
        loop {
            let n = input.read(&mut bytes).await?;
            if n == 0 {
                break;
            }
            s.send(bytes[..n].to_vec()).await?;
        }
        // An explicit end marker distinguishes a successful empty object
        // from an interrupted stream or an early half-close.
        s.send(Vec::<u8>::new()).await?;
        s.finish()?;
        one(&mut s).await
    }
    /// Write to a temporary destination and publish it only after success.
    /// None means the object is not present in this space.
    pub async fn get(
        &self,
        space: &str,
        key: &str,
        mut output: impl AsyncWrite + Unpin,
    ) -> Result<Option<ObjectInfo>> {
        let mut s = self
            .start(ObjectRequest::Get {
                space: space.into(),
                key: key.into(),
            })
            .await?;
        s.finish()?;
        let info: Option<ObjectInfo> = header(&mut s).await?;
        let mut size = 0;
        while let Some(data) = s.recv().await? {
            size += data.len() as u64;
            ensure!(
                info.as_ref().is_some_and(|i| size <= i.size),
                "excess object data"
            );
            output.write_all(&data).await?;
        }
        ensure!(
            size == info.as_ref().map_or(0, |i| i.size),
            "incomplete object data"
        );
        output.flush().await?;
        Ok(info)
    }
    pub async fn remove(&self, space: &str, key: &str) -> Result<bool> {
        self.request(ObjectRequest::Remove {
            space: space.into(),
            key: key.into(),
        })
        .await
    }
    /// Up to 128 keys in byte order. Use the last key as the next cursor.
    pub async fn list(&self, space: &str, after: Option<&str>) -> Result<Page> {
        self.request(ObjectRequest::List {
            space: space.into(),
            after: after.map(str::to_owned),
        })
        .await
    }
    pub async fn usage(&self) -> Result<Usage> {
        self.request(ObjectRequest::Usage).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paths_remain_opaque() {
        for key in ["", ".", "..", "/", "a/b", "a\\b", "%20", "\0", "..hidden"] {
            assert!(
                !ObjectRequest::Get {
                    key: key.into(),
                    space: "user".into()
                }
                .valid()
            );
        }
        assert!(
            ObjectRequest::Put {
                space: "user".into(),
                key: "1.x_y-2".into()
            }
            .valid()
        );
        assert!(
            serde_json::from_str::<ObjectRequest>(
                r#"{"action":"get","space":"a","key":"b","service_id":"other"}"#
            )
            .is_err()
        );
    }
}
