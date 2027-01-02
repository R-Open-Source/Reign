//! Package acquisition and administrator-bound change previews. Available
//! releases are selected only by digest from the verified, pinned catalog.
use super::Manager;
use crate::{
    Shared,
    auth::{Session, secret},
    error::{Error, Result},
};
use anyhow::{Context, ensure};
use reign_package::{Catalog, Description, MAX_CATALOG, hash, unpack};
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Staged {
    pub path: PathBuf,
    pub owner: String,
    pub info: Description,
    pub expires: Instant,
}

async fn fetch(url: url::Url, max: usize) -> anyhow::Result<Vec<u8>> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(90))
        .connect_timeout(Duration::from_secs(8))
        .build()?;
    let mut response = client.get(url).send().await.context("连接发布目录失败")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK
            && response.content_length().is_none_or(|n| n <= max as u64),
        "下载失败或文件过大"
    );
    let mut body = Vec::new();
    while let Some(bytes) = response.chunk().await? {
        ensure!(body.len() + bytes.len() <= max, "文件过大");
        body.extend_from_slice(&bytes);
    }
    Ok(body)
}
pub fn current(c: &Catalog) -> bool {
    c.expires_at > chrono::Utc::now().timestamp()
}

pub async fn refresh(app: &Shared, admin: Session) -> Result<()> {
    let url = app
        .cfg
        .catalog_url
        .as_deref()
        .ok_or(Error::bad("未配置官方目录，可离线导入签名服务包。"))?;
    let _guard = app
        .managed
        .transfer
        .try_acquire()
        .map_err(|_| Error::bad("已有下载或验签任务。"))?;
    let raw = fetch(
        url.parse().map_err(|_| Error::bad("目录地址无效。"))?,
        MAX_CATALOG,
    )
    .await
    .map_err(|_| Error::bad("无法获取服务目录，已保留上一次验证结果。"))?;
    let catalog = Catalog::decode(&raw, &app.cfg.publishers)
        .map_err(|_| Error::bad("目录签名或格式无效。"))?;
    if !current(&catalog) {
        return Err(Error::bad("目录已过期。"));
    }
    let keys = app.cfg.publishers.clone();
    let sequence = catalog.sequence;
    let mut tx = app.db.pool.begin().await?;
    admin.check(&mut tx).await?;
    if let Some(saved) =
        sqlx::query_scalar::<_, Vec<u8>>("SELECT signed FROM service_catalog WHERE id=1 FOR UPDATE")
            .fetch_optional(&mut *tx)
            .await?
        && let Ok(prev) = Catalog::decode(&saved, &keys)
        && (sequence < prev.sequence || sequence == prev.sequence && raw != saved)
    {
        return Err(Error::bad("目录版本回退或同版本内容不一致。"));
    }
    sqlx::query("INSERT INTO service_catalog(id,signed) VALUES(1,$1) ON CONFLICT(id) DO UPDATE SET signed=excluded.signed")
        .bind(raw).execute(&mut *tx).await?;
    tx.commit().await?;
    *app.managed.catalog.write().unwrap() = Some(catalog);
    Ok(())
}

pub async fn download(app: &Shared, admin: &Session, digest: &str) -> Result<String> {
    let _guard = app
        .managed
        .transfer
        .try_acquire()
        .map_err(|_| Error::bad("已有下载或验签任务。"))?;
    if app.cfg.github_catalog {
        let (info, bytes) = app
            .managed
            .github
            .package(&app.managed.root, digest)
            .await
            .map_err(|_| Error::bad("GitHub 服务包已变更、过期或校验失败，请重新检查更新。"))?;
        return stage_verified(app, admin, info, bytes).await;
    }
    let url = app
        .cfg
        .catalog_url
        .as_deref()
        .ok_or(Error::bad("未配置服务目录。"))?;
    let entry = app
        .managed
        .catalog
        .read()
        .unwrap()
        .as_ref()
        .filter(|c| current(c))
        .and_then(|c| {
            c.releases
                .iter()
                .find(|r| r.sha256 == digest && r.platform == reign_package::platform())
        })
        .cloned()
        .ok_or(Error::bad("版本不可用，请刷新目录。"))?;
    let base = url::Url::parse(url).map_err(|_| Error::bad("目录地址错误。"))?;
    let target = base
        .join(&entry.file)
        .map_err(|_| Error::bad("下载地址错误。"))?;
    let raw = fetch(target, entry.length as usize)
        .await
        .map_err(|_| Error::bad("下载失败，请检查服务源。"))?;
    if hash(&raw) != entry.sha256 || raw.len() as u64 != entry.length {
        return Err(Error::bad("制品与目录摘要不一致。"));
    }
    stage(app, admin, raw, Some(entry)).await
}

pub async fn stage(
    app: &Shared,
    admin: &Session,
    raw: Vec<u8>,
    entry: Option<reign_package::Entry>,
) -> Result<String> {
    let keys = app.cfg.publishers.clone();
    let (info, bytes) = tokio::task::spawn_blocking(move || {
        let pkg = unpack(&raw, &keys)?;
        if let Some(entry) = entry {
            ensure!(
                entry.id == pkg.info.id()
                    && entry.release == pkg.info.manifest.release
                    && entry.name == pkg.info.manifest.name,
                "目录与制品信息不一致"
            );
        }
        Ok::<_, anyhow::Error>((pkg.info, raw))
    })
    .await?
    .map_err(|e| {
        eprintln!("服务包校验失败 {e}");
        Error::bad("服务包未通过验证，请检查发布者签名、文件格式和客户端声明。")
    })?;
    stage_verified(app, admin, info, bytes).await
}

async fn stage_verified(
    app: &Shared,
    admin: &Session,
    info: Description,
    bytes: Vec<u8>,
) -> Result<String> {
    app.managed.validate(app, &info).map_err(|e| {
        eprintln!("准入失败 {e}");
        Error::bad("版本、平台、数据格式或应用归属不兼容。")
    })?;
    let session = admin.clone();
    session.check(&mut *app.db.pool.acquire().await?).await?;
    let ticket = secret();
    let path = app.managed.root.join("staging").join(&ticket);
    let mut staged = app.managed.staged.lock().await;
    if staged.len() >= 8 {
        return Err(Error::bad("暂存区已满，等待现有预览过期。"));
    }
    let out = path.clone();
    tokio::task::spawn_blocking(move || super::store::write_file(&out, &bytes, 0o400)).await??;
    staged.insert(
        ticket.clone(),
        Staged {
            path,
            owner: admin.hash.clone(),
            info,
            expires: Instant::now() + Duration::from_secs(600),
        },
    );
    Ok(ticket)
}

impl Manager {
    pub async fn preview(&self, admin: &Session, ticket: &str, consume: bool) -> Result<Staged> {
        let mut staged = self.staged.lock().await;
        let v = staged
            .get(ticket)
            .filter(|v| v.owner == admin.hash && v.expires > Instant::now())
            .cloned()
            .ok_or(Error::bad("服务包预览已过期或属于其他管理员。"))?;
        if consume {
            staged.remove(ticket);
        }
        Ok(v)
    }
}
