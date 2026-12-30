use axum::{
    Json,
    http::{StatusCode, header::WWW_AUTHENTICATE},
    response::{IntoResponse, Response},
};
use serde_json::json;

pub enum Error {
    OAuth(&'static str),
    Api(StatusCode, &'static str),
    Page(StatusCode, &'static str),
    Internal(anyhow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn bad(msg: &'static str) -> Self {
        Self::Page(StatusCode::BAD_REQUEST, msg)
    }
    pub fn forbidden() -> Self {
        Self::Page(StatusCode::FORBIDDEN, "当前账号无权执行这项操作。")
    }
    pub fn unauthorized() -> Self {
        Self::Api(StatusCode::UNAUTHORIZED, "invalid_token")
    }
}

impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        // Database errors may include SQL parameters, constraint values or credentials.
        let code = err
            .as_database_error()
            .and_then(|d| d.code())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "connection".into());
        Self::Internal(anyhow::anyhow!("PostgreSQL 请求失败 ({code})"))
    }
}

impl From<anyhow::Error> for Error {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(err)
    }
}

impl From<tokio::task::JoinError> for Error {
    fn from(err: tokio::task::JoinError) -> Self {
        Self::Internal(err.into())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::OAuth(err) => (StatusCode::BAD_REQUEST, err),
            Self::Api(status, err) => (status, err),
            Self::Page(status, msg) => {
                return (status, crate::web::message("无法完成操作", msg)).into_response();
            }
            Self::Internal(e) => {
                eprintln!("Reign 内部错误 {e:#}");
                (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
            }
        };
        let mut res = (status, Json(json!({"error":error}))).into_response();
        if status == StatusCode::UNAUTHORIZED {
            res.headers_mut().insert(
                WWW_AUTHENTICATE,
                "Bearer error=\"invalid_token\"".parse().unwrap(),
            );
        } else if error == "insufficient_scope" {
            res.headers_mut().insert(
                WWW_AUTHENTICATE,
                "Bearer error=\"insufficient_scope\"".parse().unwrap(),
            );
        }
        res
    }
}
