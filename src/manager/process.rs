// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

use super::{Record, resources, store};
use crate::journal::Origin;
use crate::{Shared, auth::secret};
use anyhow::{Context, Result, ensure};
use reign_service::Registration;
use std::{
    process::Stdio,
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    sync::Mutex,
    time::timeout,
};
use zeroize::{Zeroize, Zeroizing};

pub struct Live {
    child: Mutex<Child>,
    pub connection: route::Connection,
    pub epoch: u64,
    pub active: AtomicUsize,
    pub origin: Origin,
    pub requests: std::sync::Mutex<std::collections::HashMap<String, (String, String)>>,
    _work: Option<tempfile::TempDir>,
}

impl Live {
    pub fn ready(&self) -> bool {
        !self.connection.is_closed() && self.connection.leases().ready()
    }

    pub async fn stop(&self) -> Result<()> {
        self.connection.close();
        let mut child = self.child.lock().await;
        if timeout(Duration::from_secs(3), child.wait()).await.is_err() {
            child.kill().await?;
        }
        let _ = child.wait().await?;
        Ok(())
    }

    pub async fn start(app: &Shared, record: &Record, mode: resources::Mode) -> Result<Arc<Self>> {
        let root = app.managed.root.clone();
        let info = record.active.clone();
        let keys = app.cfg.publishers.clone();
        let program =
            tokio::task::spawn_blocking(move || store::program(&root, &info, &keys)).await??;
        let data_dir = store::data_path(&app.managed.root, record)?;
        ensure!(data_dir.is_dir(), "持久化服务数据目录缺失，拒绝自动重建");
        let manifest = &record.active.manifest;
        let mut redactions = Zeroizing::new(Vec::<String>::new());
        let mut work = None;
        let mut working = data_dir.clone();
        let resources = if manifest.manifest_version == 2 {
            let (base, path, m) = (app.managed.root.clone(), data_dir.clone(), manifest.clone());
            let mut res =
                tokio::task::spawn_blocking(move || resources::provision(&base, &path, &m, mode))
                    .await??;
            res.config = app.managed.key.resolve(manifest, &record.settings)?;
            for (k, field) in &manifest.config {
                if field.kind == reign_package::Kind::Secret
                    && let Some(value) = res.config.get(k).and_then(|v| v.as_str())
                {
                    redactions.push(value.to_owned());
                }
            }
            // New services have an ephemeral working directory. Only SDK resources
            // and the migration source under data_dir are durable.
            let base = app.managed.root.join("work");
            resources::directory(&base, false)?;
            let scratch = tempfile::Builder::new()
                .prefix("instance-")
                .tempdir_in(base)?;
            working = scratch.path().to_owned();
            work = Some(scratch);
            Some(res)
        } else {
            None
        };
        let reg = Registration {
            service_id: record.active.id().into(),
            instance_id: secret(),
            release: record.active.manifest.release.to_string(),
            api_major: record.active.manifest.api_major,
            manifest_sha256: record.active.manifest_sha256.clone(),
        };
        let origin = Origin {
            service: reg.service_id.clone(),
            release: reg.release.clone(),
            instance: reg.instance_id.clone(),
        };
        let mut approval = app
            .gateway
            .approve(reg, record.generation, data_dir.clone())?;
        approval.bootstrap.resources = resources;
        let bytes = Zeroizing::new(serde_json::to_vec(&approval.bootstrap)?);
        ensure!(bytes.len() <= 65536, "服务启动配置超限");
        redactions.push(approval.bootstrap.client_key.clone());
        approval.bootstrap.client_key.zeroize();
        // Do not inherit the gateway environment, flags, logging or publishing credentials.
        let mut command = Command::new(program);
        command
            .env_clear()
            .current_dir(&working)
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .context("无法启动服务，请检查平台与挂载执行权限")?;
        let secrets = Arc::new(redactions);
        app.logs.pipe(
            origin.clone(),
            false,
            manifest.logging.unwrap_or_default().level,
            child.stdout.take().context("缺少标准输出")?,
            secrets.clone(),
        );
        app.logs.pipe(
            origin.clone(),
            true,
            manifest.logging.unwrap_or_default().level,
            child.stderr.take().context("缺少标准错误")?,
            secrets,
        );
        let mut writer = child.stdin.take().context("缺少引导通道")?;
        let result = timeout(
            Duration::from_secs(if manifest.manifest_version == 2 {
                120
            } else {
                20
            }),
            async {
                writer.write_all(&bytes).await?;
                writer.shutdown().await?;
                drop(writer);
                tokio::select! {
                    _=app.shutdown.cancelled()=>anyhow::bail!("Reign 正在退出"),
                    _=child.wait()=>anyhow::bail!("服务在就绪前退出"),
                    conn=&mut approval.rx=>conn.context("未能完成双向认证、注册或业务探测"),
                }
            },
        )
        .await
        .context("服务注册超时")
        .and_then(|r| r);
        let (connection, epoch) = match result {
            Ok(pair) => pair,
            Err(e) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(e);
            }
        };
        if let Some(expected) = manifest.schema() {
            let check =
                tokio::task::spawn_blocking(move || resources::check_schema(&data_dir, expected))
                    .await?;
            if let Err(e) = check {
                connection.close();
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(e);
            }
        }
        Ok(Arc::new(Self {
            origin,
            requests: Default::default(),
            _work: work,
            connection,
            epoch,
            active: AtomicUsize::new(0),
            child: Mutex::new(child),
        }))
    }
}
