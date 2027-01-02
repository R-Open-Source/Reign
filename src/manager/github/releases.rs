// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! GitHub metadata is a discovery hint only. Neither keys, URLs nor paths
//! supplied by an asset are used to decide what to trust or where to write.
use super::Source;
use anyhow::{Context, Result, ensure};
use reign_package::MAX_PACKAGE;
use reqwest::{Client, StatusCode, Url, header, redirect};
use semver::Version;
use serde::Deserialize;
use std::time::Duration;

#[derive(Deserialize)]
struct Release {
    draft: bool,
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    id: u64,
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
}

#[derive(Debug)]
pub(super) struct Candidate {
    pub version: Version,
    pub digest: String,
    pub size: u64,
    id: u64,
}

fn select(releases: Vec<Release>, source: &Source, platform: &str) -> Result<Option<Candidate>> {
    let mut best: Option<Candidate> = None;
    for release in releases.into_iter().filter(|r| !r.draft) {
        let tag = release
            .tag_name
            .strip_prefix('v')
            .unwrap_or(&release.tag_name);
        let Ok(version) = Version::parse(tag) else {
            continue;
        };
        if best.as_ref().is_some_and(|old| version < old.version) {
            continue;
        }
        let name = format!("{}-{version}-{platform}.reign", source.id);
        let server = format!("{}-server-{version}-{platform}.reign", source.id);
        for asset in release.assets {
            if asset.state != "uploaded" || !(asset.name == name || asset.name == server) {
                continue;
            }
            let digest = asset
                .digest
                .as_deref()
                .and_then(|s| s.strip_prefix("sha256:"))
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .context("缺少 GitHub SHA-256")?;
            ensure!(
                asset.id > 0 && (1..=MAX_PACKAGE as u64).contains(&asset.size),
                "附件大小或编号无效"
            );
            if let Some(old) = &best {
                ensure!(
                    version != old.version || digest == old.digest,
                    "同版本存在多个不同的制品"
                );
            }
            best = Some(Candidate {
                version: version.clone(),
                digest: digest.to_ascii_lowercase(),
                size: asset.size,
                id: asset.id,
            });
        }
    }
    Ok(best)
}

fn asset_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && matches!(
            url.host_str(),
            Some(
                "release-assets.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
                    | "objects.githubusercontent.com"
            )
        )
}

pub(super) fn client(proxy: Option<&Url>) -> Result<Client> {
    let builder = Client::builder()
        .user_agent(concat!("Reign/", env!("CARGO_PKG_VERSION")))
        .no_proxy()
        .https_only(true)
        .redirect(redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(180));
    let builder = if let Some(url) = proxy {
        builder.proxy(reqwest::Proxy::https(url.as_str())?)
    } else {
        builder
    };
    Ok(builder.build()?)
}

async fn get(client: &Client, url: &str, max: usize, binary: bool) -> Result<Vec<u8>> {
    let mut response = client
        .get(url)
        .timeout(Duration::from_secs(if binary { 180 } else { 25 }))
        .header(
            header::ACCEPT,
            if binary {
                "application/octet-stream"
            } else {
                "application/vnd.github+json"
            },
        )
        .send()
        .await?;
    // A release download can be served directly or redirected to a short-lived
    // signed CDN URL. Never follow arbitrary Location headers or log the query.
    if binary && response.status() == StatusCode::FOUND {
        let target = Url::parse(
            response
                .headers()
                .get(header::LOCATION)
                .context("缺少附件地址")?
                .to_str()?,
        )?;
        ensure!(asset_url(&target), "拒绝未知的下载地址");
        response = client.get(target).send().await?;
    }
    ensure!(
        response.status() == StatusCode::OK
            && response.content_length().is_none_or(|n| n <= max as u64),
        "GitHub 请求失败或响应过大"
    );
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(body.len() + chunk.len() <= max, "GitHub 响应过大");
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[derive(Deserialize)]
struct Repository {
    full_name: String,
    fork: bool,
    archived: bool,
    disabled: bool,
    private: bool,
}

fn repositories(repos: Vec<Repository>, keys: &[String]) -> Vec<Source> {
    if keys.is_empty() {
        return Vec::new();
    }
    repos
        .into_iter()
        .filter_map(|repo| {
            if repo.private || repo.fork || repo.archived || repo.disabled {
                return None;
            }
            let name = repo.full_name.strip_prefix("R-Open-Source/")?;
            let id = name.to_ascii_lowercase();
            if !reign_package::valid_id(&id)
                || matches!(id.as_str(), "core" | "route" | "route-sdk" | "reign")
                || super::OFFICIAL
                    .iter()
                    .any(|(known, _)| known.eq_ignore_ascii_case(name))
            {
                return None;
            }
            Some(Source {
                repo: name.to_owned(),
                id,
                keys: keys.to_vec(),
            })
        })
        .collect()
}

pub(super) async fn additional(client: &Client, keys: &[String]) -> Result<Vec<Source>> {
    let url =
        "https://api.github.com/orgs/R-Open-Source/repos?type=public&per_page=100&sort=full_name";
    let raw = get(client, url, 2 * 1024 * 1024, false).await?;
    Ok(repositories(serde_json::from_slice(&raw)?, keys))
}

pub(super) async fn latest(client: &Client, source: &Source) -> Result<Option<Candidate>> {
    // /latest would silently omit pre-releases.
    let url = format!(
        "https://api.github.com/repos/R-Open-Source/{}/releases?per_page=20",
        source.repo
    );
    let raw = get(client, &url, 4 * 1024 * 1024, false).await?;
    select(
        serde_json::from_slice(&raw)?,
        source,
        &reign_package::platform(),
    )
}

pub(super) async fn download(
    client: &Client,
    source: &Source,
    pick: &Candidate,
) -> Result<Vec<u8>> {
    let url = format!(
        "https://api.github.com/repos/R-Open-Source/{}/releases/assets/{}",
        source.repo, pick.id
    );
    let raw = get(client, &url, pick.size as usize, true).await?;
    ensure!(
        raw.len() as u64 == pick.size && reign_package::hash(&raw) == pick.digest,
        "GitHub 附件与摘要不匹配"
    );
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn package(version: &str, platform: &str, suffix: &str) -> Release {
        serde_json::from_value(json!({
            "tag_name":format!("v{version}"),"draft":false,"prerelease":true,
            "assets":[{
                "name":format!("rift{suffix}-{version}-{platform}.reign"),
                "id":123, "state":"uploaded", "size":100,
                "digest":format!("sha256:{}", "a".repeat(64)),
                "browser_download_url":"http://example.invalid/not-used"
            }]
        }))
        .unwrap()
    }

    #[test]
    fn select_matching_platform_by_version_including_previews() -> Result<()> {
        let source = &super::super::builtins()[0];
        let mut draft = package("2.0.0", "linux-arm64", "");
        draft.draft = true;
        let mut mismatch = package("4.0.0", "linux-arm64", "");
        mismatch.tag_name = "v5.0.0".to_owned();
        let releases = vec![
            draft,
            mismatch,
            package("3.0.0", "linux-amd64", ""),
            package("0.9.0", "linux-arm64", ""),
            package("0.10.0-pre.10", "linux-arm64", "-server"),
            package("0.10.0-pre.9", "linux-arm64", ""),
        ];
        let best = select(releases, source, "linux-arm64")?.unwrap();
        assert_eq!(best.version.to_string(), "0.10.0-pre.10");
        assert_eq!(best.id, 123);
        assert!(
            select(
                vec![package("0.9.1", "linux-arm64", "")],
                source,
                "linux-amd64"
            )?
            .is_none()
        );
        Ok(())
    }

    #[test]
    fn reject_ambiguous_missing_or_oversized_assets() {
        let source = &super::super::builtins()[0];
        let valid = || package("1.0.0", "linux-amd64", "");
        let mut conflict = valid();
        conflict.assets[0].digest = Some(format!("sha256:{}", "b".repeat(64)));
        assert!(select(vec![valid(), conflict], source, "linux-amd64").is_err());
        let mut bad = valid();
        bad.assets[0].digest = None;
        assert!(select(vec![bad], source, "linux-amd64").is_err());
        let mut huge = valid();
        huge.assets[0].size = MAX_PACKAGE as u64 + 1;
        assert!(select(vec![huge], source, "linux-amd64").is_err());
    }

    #[test]
    fn github_cdn_only() {
        assert!(asset_url(
            &Url::parse("https://release-assets.githubusercontent.com/file?token=demo").unwrap()
        ));
        for url in [
            "http://release-assets.githubusercontent.com/file",
            "https://release-assets.githubusercontent.com.invalid/file",
            "https://github.com@127.0.0.1/file",
            "https://user@objects.githubusercontent.com/file",
            "https://objects.githubusercontent.com:8080/file",
            "https://127.0.0.1/file",
        ] {
            assert!(!asset_url(&Url::parse(url).unwrap()));
        }
    }

    #[test]
    fn new_products_use_existing_keys_without_overriding_builtins() {
        let list = || {
            let mut repos = Vec::new();
            for name in [
                "R-Open-Source/New-app",
                "R-Open-Source/RIFT",
                "R-Open-Source/Route-SDK",
                "R-Open-Source/../outside",
                "Other/Example",
                "R-Open-Source/Discontinued",
                "R-Open-Source/Fork",
            ] {
                repos.push(Repository {
                    full_name: name.to_owned(),
                    fork: name.ends_with("Fork"),
                    private: false,
                    archived: name.ends_with("Discontinued"),
                    disabled: false,
                });
            }
            repos
        };
        let keys = vec![super::super::OFFICIAL[1].1.to_owned()];
        assert!(repositories(list(), &[]).is_empty());
        let repos = repositories(list(), &keys);
        assert_eq!(repos.len(), 1);
        assert_eq!(repos[0].id, "new-app");
        assert_eq!(repos[0].keys, keys);
    }
}
