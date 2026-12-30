use crate::{
    App,
    error::{Error, Result},
};
use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::{
    http::{
        HeaderMap, StatusCode,
        header::{COOKIE, SET_COOKIE},
    },
    response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row, postgres::PgRow};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub fn secret() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub fn digest(raw: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
}

pub fn equal(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn valid_username(name: &str) -> bool {
    (3..=48).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn password_hash(password: &str) -> Result<String> {
    if password.chars().count() < 12 || password.len() > 256 {
        return Err(Error::bad("密码至少需要 12 个字符，且不能超过 256 字节。"));
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| anyhow::anyhow!("密码处理失败").into())
}

impl App {
    pub async fn password_job<T: Send + 'static>(
        &self,
        job: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let slot = self
            .password_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Page(StatusCode::TOO_MANY_REQUESTS, "登录繁忙，请稍后再试。"))?;
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            job()
        })
        .await?
    }

    pub async fn verify(&self, password: String, hash: Option<String>) -> Result<bool> {
        let password = Zeroizing::new(password);
        let found = hash.is_some();
        let hash = hash.unwrap_or_else(|| self.dummy_hash.clone());
        self.password_job(move || {
            let parsed = PasswordHash::new(&hash).map_err(|_| anyhow::anyhow!("无效密码记录"))?;
            Ok(Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
                && found)
        })
        .await
    }

    pub fn cookie<'a>(&self, headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        let key = self.cookie_name(name);
        headers
            .get_all(COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|v| v.trim().split_once('='))
            .find_map(|(k, v)| (k == key && v.len() == 43).then_some(v))
    }

    fn cookie_name(&self, name: &str) -> String {
        let prefix = if self.cfg.secure() { "__Host-" } else { "" };
        format!("{prefix}reign_{name}")
    }

    pub fn set_cookie(&self, res: &mut Response, name: &str, value: &str, age: u32) {
        let secure = if self.cfg.secure() { "; Secure" } else { "" };
        let header = format!(
            "{}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={age}{secure}",
            self.cookie_name(name)
        );
        res.headers_mut()
            .append(SET_COOKIE, header.parse().unwrap());
    }

    pub async fn session(&self, headers: &HeaderMap) -> Result<Option<Session>> {
        let Some(token) = self.cookie(headers, "session") else {
            return Ok(None);
        };
        let hash = digest(token);
        let csrf = csrf(token);
        let row = sqlx::query("SELECT u.id,u.username,u.display_name,u.admin,u.active FROM users u JOIN
             sessions s ON s.user_id=u.id WHERE s.hash=$1 AND s.expires>EXTRACT(EPOCH FROM now()) AND u.active")
             .bind(&hash).fetch_optional(&self.db.pool).await?;
        Ok(row
            .as_ref()
            .map(User::row)
            .transpose()?
            .map(|user| Session { user, hash, csrf }))
    }

    /// Password verification and login limits are shared by the trusted
    /// native module and the browser account portal. Never log the input.
    pub async fn authenticate_password(
        &self,
        peer: std::net::IpAddr,
        name: &str,
        password: String,
    ) -> Result<Option<(String, String, String)>> {
        let username = name.trim().to_ascii_lowercase();
        let password = Zeroizing::new(password);
        if !self.limits.allow(format!("login-ip:{peer}"), 120, 60)
            || !self
                .limits
                .allow(format!("login-user:{}", digest(&username)), 10, 60)
        {
            return Err(Error::Page(
                StatusCode::TOO_MANY_REQUESTS,
                "尝试次数过多，请一分钟后再登录。",
            ));
        }
        let row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT id,password_hash,username FROM users WHERE lower(username)=$1 AND active",
        )
        .bind(&username)
        .fetch_optional(&self.db.pool)
        .await?;
        if password.len() <= 256
            && self
                .verify(password.to_string(), row.as_ref().map(|r| r.1.clone()))
                .await?
        {
            return Ok(row);
        }
        let mut conn = self.db.pool.acquire().await?;
        crate::audit::record(
            &mut conn,
            "anonymous",
            "reign",
            "account.login",
            "denied",
            "",
        )
        .await?;
        Ok(None)
    }

    pub async fn require(
        &self,
        headers: &HeaderMap,
        form_csrf: &str,
        admin: bool,
    ) -> Result<Session> {
        let session = self.session(headers).await?.ok_or_else(Error::forbidden)?;
        if !equal(form_csrf, &session.csrf) || (admin && !session.user.admin) {
            return Err(Error::forbidden());
        }
        Ok(session)
    }

    pub async fn identity(&self, hash: String) -> Result<Identity> {
        let row = sqlx::query(
            "SELECT u.id,u.username,u.display_name,g.client_id,g.scope,g.id,g.access_expires
             FROM grants g JOIN users u ON u.id=g.user_id WHERE g.access_hash=$1
             AND g.access_expires>EXTRACT(EPOCH FROM now()) AND g.expires>EXTRACT(EPOCH FROM now()) AND u.active")
             .bind(&hash).fetch_optional(&self.db.pool).await?.ok_or_else(Error::unauthorized)?;
        let mut user = Identity {
            sub: row.try_get(0)?,
            username: row.try_get(1)?,
            display_name: row.try_get(2)?,
            client_id: row.try_get(3)?,
            scope: row.try_get(4)?,
            grant: row.try_get(5)?,
            expires: row.try_get(6)?,
            hash,
            issuer: String::new(),
        };
        let client = self
            .client(&user.client_id)
            .ok_or_else(Error::unauthorized)?;
        if user
            .scope
            .split(' ')
            .any(|s| !client.scopes.iter().any(|allowed| s == allowed))
        {
            return Err(Error::unauthorized());
        }
        user.issuer = self.cfg.issuer.clone();
        Ok(user)
    }

    pub async fn grant_exists(&self, grant: String) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS(SELECT FROM grants WHERE id=$1 AND expires>EXTRACT(EPOCH FROM now()))",
        )
        .bind(grant)
        .fetch_one(&self.db.pool)
        .await
        .unwrap_or(false)
    }
}

pub fn csrf(token: &str) -> String {
    digest(&format!("reign-form:{token}"))
}

#[derive(Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub admin: bool,
    pub active: bool,
}

impl User {
    pub fn row(r: &PgRow) -> sqlx::Result<Self> {
        Ok(Self {
            id: r.try_get(0)?,
            username: r.try_get(1)?,
            display_name: r.try_get(2)?,
            admin: r.try_get(3)?,
            active: r.try_get(4)?,
        })
    }
}

#[derive(Clone)]
pub struct Session {
    pub user: User,
    pub hash: String,
    pub csrf: String,
}

impl Session {
    /// Recheck in the committing transaction, including after password work.
    pub async fn check(&self, db: &mut PgConnection) -> Result<()> {
        let exists = sqlx::query(
            "SELECT 1 FROM sessions s JOIN users u ON s.user_id=u.id
             WHERE s.hash=$1 AND s.user_id=$2 AND s.expires>EXTRACT(EPOCH FROM now())
             AND u.active AND u.admin=$3 FOR SHARE OF u,s",
        )
        .bind(&self.hash)
        .bind(&self.user.id)
        .bind(self.user.admin)
        .fetch_optional(db)
        .await?
        .is_some();
        if !exists {
            return Err(Error::forbidden());
        }
        Ok(())
    }
}

#[derive(Serialize, Clone)]
pub struct Identity {
    pub issuer: String,
    #[serde(skip)]
    pub grant: String,
    #[serde(skip)]
    pub expires: i64,
    pub sub: String,
    pub username: String,
    pub display_name: String,
    #[serde(skip)]
    pub client_id: String,
    #[serde(skip)]
    pub scope: String,
    #[serde(skip)]
    pub hash: String,
}

#[derive(Default)]
pub struct Limits(Mutex<HashMap<String, (Instant, u32)>>);

impl Limits {
    pub fn allow(&self, key: String, limit: u32, seconds: u64) -> bool {
        let mut entries = self.0.lock().unwrap();
        let now = Instant::now();
        if entries.len() >= 8192 {
            entries.retain(|_, (until, _)| *until > now);
            if entries.len() >= 8192 && !entries.contains_key(&key) {
                return false;
            }
        }
        let fresh = (now + Duration::from_secs(seconds), 0);
        let bucket = entries.entry(key).or_insert(fresh);
        if bucket.0 <= now {
            *bucket = fresh;
        }
        if bucket.1 >= limit {
            return false;
        }
        bucket.1 += 1;
        true
    }
}

impl Identity {
    pub fn granted(&self, scope: &str) -> bool {
        self.scope.split(' ').any(|s| s == scope)
    }
    pub fn space(&self, service: &str) -> String {
        digest(&format!("{}\0{}\0{}", self.issuer, service, self.sub))
    }
}
