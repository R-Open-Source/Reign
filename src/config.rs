use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub issuer: String,
    pub bind: SocketAddr,
    pub database: PathBuf,
    pub module_dir: PathBuf,
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default = "default_route")]
    pub route_bind: SocketAddr,
    #[serde(default = "default_private")]
    pub service_bind: SocketAddr,
    #[serde(default)]
    pub route_port: Option<u16>,
    #[serde(default)]
    pub publishers: Vec<String>,
    #[serde(default)]
    pub catalog_url: Option<String>,
}

pub use reign_package::{Client, valid_id};
fn default_route() -> SocketAddr {
    "127.0.0.1:8788".parse().unwrap()
}
fn default_private() -> SocketAddr {
    "127.0.0.1:8789".parse().unwrap()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let mut cfg: Self = toml::from_str(
            &std::fs::read_to_string(path)
                .with_context(|| format!("无法读取 {}", path.display()))?,
        )?;
        let base = path.parent().unwrap_or(Path::new("."));
        cfg.database = base.join(&cfg.database);
        cfg.module_dir = base.join(&cfg.module_dir);
        if let Ok(issuer) = std::env::var("REIGN_ISSUER") {
            cfg.issuer = issuer;
        }
        if let Ok(bind) = std::env::var("REIGN_BIND") {
            cfg.bind = bind.parse().context("REIGN_BIND 格式不正确")?;
        }
        if let Some(db) = std::env::var_os("REIGN_DATABASE") {
            cfg.database = db.into();
        }
        if let Some(dir) = std::env::var_os("REIGN_MODULE_DIR") {
            cfg.module_dir = dir.into();
        }
        let url = Url::parse(&cfg.issuer)?;
        ensure!(
            url.origin().ascii_serialization() == cfg.issuer,
            "issuer 必须是规范的公开来源，不带路径和末尾斜杠"
        );
        ensure!(
            url.scheme() == "https"
                || (url.scheme() == "http"
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"))),
            "仅本机回环地址可以使用 HTTP issuer，其他部署请使用 HTTPS"
        );
        let mut ids = HashSet::new();
        for c in &cfg.clients {
            c.validate()?;
            ensure!(ids.insert(&c.id), "重复客户端 {}", c.id);
        }
        if let Ok(v) = std::env::var("REIGN_ROUTE_BIND") {
            cfg.route_bind = v.parse()?;
        }
        if let Ok(v) = std::env::var("REIGN_SERVICE_BIND") {
            cfg.service_bind = v.parse()?;
        }
        if let Ok(v) = std::env::var("REIGN_ROUTE_PORT") {
            cfg.route_port = Some(v.parse()?);
        }
        ensure!(
            cfg.service_bind.ip().is_loopback() && cfg.route_port != Some(0),
            "内部服务需监听回环地址，公开端口不可为 0"
        );
        if let Ok(v) = std::env::var("REIGN_PUBLISHERS")
            && !v.trim().is_empty()
        {
            cfg.publishers = v.split(',').map(|k| k.trim().to_owned()).collect();
        }
        ensure!(
            cfg.publishers.len() <= 16
                && cfg.publishers.iter().all(|s| reign_package::valid_key(s)),
            "发布者公钥配置错误"
        );
        if let Ok(v) = std::env::var("REIGN_CATALOG_URL")
            && !v.trim().is_empty()
        {
            cfg.catalog_url = Some(v);
        }
        if let Some(s) = &cfg.catalog_url {
            let url = Url::parse(s)?;
            ensure!(
                !cfg.publishers.is_empty()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.host_str().is_some()
                    && (url.scheme() == "https"
                        || url.scheme() == "http"
                            && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))),
                "需配置公钥及可信 HTTPS 目录地址"
            );
        }
        Ok(cfg)
    }

    pub fn data_dir(&self) -> PathBuf {
        self.database
            .parent()
            .unwrap_or(Path::new("."))
            .join("managed")
    }
    pub fn server_name(&self) -> String {
        Url::parse(&self.issuer)
            .unwrap()
            .host_str()
            .unwrap()
            .trim_matches(['[', ']'])
            .to_owned()
    }
    pub fn secure(&self) -> bool {
        self.issuer.starts_with("https://")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_ports_can_change_but_the_path_and_host_cannot() {
        let app = Client {
            id: "example".into(),
            name: "Example".into(),
            device_flow: false,
            scopes: vec!["profile".into()],
            redirect_uris: vec![
                "http://127.0.0.1/auth/callback".into(),
                "http://[::1]/auth/callback".into(),
                "https://login.example.org/callback".into(),
            ],
        };
        for valid in [
            "http://127.0.0.1:43100/auth/callback",
            "http://[::1]:12400/auth/callback",
            "https://login.example.org/callback",
        ] {
            assert!(app.permits_redirect(valid));
        }
        for bad in [
            "http://127.1:5555/auth/callback",
            "http://127.0.0.1:0/auth/callback",
            "http://127.0.0.1:8080/auth/callback#bad",
            "http://127.0.0.1:8080/auth/callback/x",
            "http://localhost:8000/auth/callback",
            "https://login.example.org:444/callback",
            "https://login.example.org/other/../callback",
            "https://login.example.org/callback?x=y",
            "https://a@login.example.org/callback",
        ] {
            assert!(!app.permits_redirect(bad));
        }
    }
}
