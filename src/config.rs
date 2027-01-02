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
    pub state_dir: PathBuf,
    pub module_dir: PathBuf,
    #[serde(default)]
    pub clients: Vec<Client>,
    #[serde(default = "default_route")]
    pub route_bind: SocketAddr,
    #[serde(default = "default_private")]
    pub service_bind: SocketAddr,
    #[serde(default = "default_startup_seconds")]
    pub service_startup_seconds: u64,
    #[serde(default)]
    pub route_port: Option<u16>,
    /// Public Route location. Independent of the immutable account issuer.
    #[serde(default)]
    pub route_public: Option<String>,
    /// An explicitly provisioned, stable Route address for device lookups.
    #[serde(default)]
    pub route_directory: Option<String>,
    #[serde(default)]
    pub directory_bind: Option<SocketAddr>,
    #[serde(default)]
    pub publishers: Vec<String>,
    #[serde(default)]
    pub catalog_url: Option<String>,
    #[serde(default = "github_default")]
    pub github_catalog: bool,
    #[serde(skip)]
    pub github_proxy: Option<Url>,
}

fn github_default() -> bool {
    true
}
pub use reign_package::{Client, valid_id};
fn default_route() -> SocketAddr {
    "127.0.0.1:8788".parse().unwrap()
}
fn default_startup_seconds() -> u64 {
    180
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
        cfg.state_dir = base.join(&cfg.state_dir);
        cfg.module_dir = base.join(&cfg.module_dir);
        if let Ok(seconds) = std::env::var("REIGN_SERVICE_STARTUP_SECONDS") {
            cfg.service_startup_seconds = seconds.parse().context("服务启动时间必须为整数秒")?;
        }
        ensure!(
            (15..=86400).contains(&cfg.service_startup_seconds),
            "服务启动时间须为 15 至 86400 秒"
        );
        if let Ok(issuer) = std::env::var("REIGN_ISSUER") {
            cfg.issuer = issuer;
        }
        if let Ok(bind) = std::env::var("REIGN_BIND") {
            cfg.bind = bind.parse().context("REIGN_BIND 格式不正确")?;
        }
        ensure!(
            std::env::var_os("REIGN_DATABASE").is_none(),
            "不再支持旧数据库文件配置，请使用离线迁移工具和 REIGN_DATABASE_URL"
        );
        if let Some(dir) = std::env::var_os("REIGN_STATE_DIR") {
            cfg.state_dir = dir.into();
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
        for (name, field) in [
            ("REIGN_ROUTE_PUBLIC", &mut cfg.route_public),
            ("REIGN_ROUTE_DIRECTORY", &mut cfg.route_directory),
        ] {
            if let Ok(v) = std::env::var(name)
                && !v.is_empty()
            {
                *field = Some(v);
            }
            if let Some(uri) = field.as_ref() {
                ensure!(
                    matches!(
                        route::address::parse_address(uri),
                        Ok(route::address::AddressKind::Direct { .. })
                    ),
                    "{name} 需要 Route 直连地址"
                );
            }
        }
        if let Ok(v) = std::env::var("REIGN_DIRECTORY_BIND")
            && !v.is_empty()
        {
            cfg.directory_bind = Some(v.parse().context("REIGN_DIRECTORY_BIND 格式不正确")?);
        }
        if cfg.route_directory.is_some() {
            let bind = *cfg.directory_bind.get_or_insert("127.0.0.1:8790".parse()?);
            ensure!(
                bind.port() != 0 && bind != cfg.route_bind && bind != cfg.service_bind,
                "请为目录指定独立的固定监听端口"
            );
        } else {
            ensure!(
                cfg.directory_bind.is_none(),
                "请同时设置 REIGN_ROUTE_DIRECTORY"
            );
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
        if let Ok(v) = std::env::var("REIGN_GITHUB_CATALOG") {
            cfg.github_catalog = match v.trim() {
                "" => cfg.github_catalog,
                "1" | "true" => true,
                "0" | "false" => false,
                _ => anyhow::bail!("REIGN_GITHUB_CATALOG 仅支持 1 或 0"),
            };
        }
        if let Some(s) = &cfg.catalog_url {
            // A private mirror is an explicit choice of source. Never fall
            // back to a public network if the configured mirror is down.
            cfg.github_catalog = false;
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
        if cfg.github_catalog
            && let Ok(raw) = std::env::var("REIGN_GITHUB_PROXY")
            && !raw.trim().is_empty()
        {
            let proxy = Url::parse(raw.trim()).context("GitHub 代理地址无效")?;
            ensure!(
                matches!(proxy.scheme(), "http" | "https")
                    && proxy.host_str().is_some()
                    && proxy.username().is_empty()
                    && proxy.password().is_none()
                    && proxy.path() == "/"
                    && proxy.fragment().is_none()
                    && proxy.query().is_none(),
                "GitHub 代理仅支持 HTTP(S) 主机和端口"
            );
            cfg.github_proxy = Some(proxy);
        }
        Ok(cfg)
    }

    pub fn data_dir(&self) -> PathBuf {
        self.state_dir.join("managed")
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

pub fn optional_secret(key: &str) -> Result<Option<String>> {
    let value = std::env::var(key).ok();
    let file = std::env::var_os(format!("{key}_FILE")).filter(|s| !s.is_empty());
    if let Some(path) = file {
        ensure!(
            value.as_deref().is_none_or(str::is_empty),
            "请勿同时设置 {key} 和 {key}_FILE"
        );
        let raw = std::fs::read_to_string(path).with_context(|| format!("无法读取 {key}_FILE"))?;
        let raw = raw.trim_end_matches(['\n', '\r']);
        ensure!(
            !raw.is_empty() && raw.len() <= 16384 && !raw.chars().any(char::is_control),
            "{key}_FILE 无效"
        );
        Ok(Some(raw.into()))
    } else {
        Ok(value.filter(|v| !v.is_empty()))
    }
}
pub fn required_secret(key: &str) -> Result<String> {
    optional_secret(key)?.with_context(|| format!("需要配置 {key} 或 {key}_FILE"))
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
            native_login: false,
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
