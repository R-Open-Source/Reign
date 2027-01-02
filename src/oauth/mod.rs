pub(crate) mod activity;
mod authorize;
mod device;
pub(crate) mod token;

use crate::{
    App, Shared,
    config::Client,
    error::{Error, Result},
};
use axum::{
    Form, Json, Router,
    extract::{State, rejection::FormRejection},
    routing::{get, post},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const INVALID: Error = Error::OAuth("invalid_request");
const GRANT: Error = Error::OAuth("invalid_grant");
type OAuthForm<T> = std::result::Result<Form<T>, FormRejection>;

pub fn router() -> Router<Shared> {
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route(
            "/oauth/authorize",
            get(authorize::start).post(authorize::decide),
        )
        .route("/oauth/device/code", post(device::issue))
        .route("/device", get(device::page).post(device::decide))
        .route("/oauth/token", post(token::exchange))
        .route("/oauth/revoke", post(token::revoke))
}

impl App {
    pub(crate) fn oauth_client(&self, id: &str) -> Result<Client> {
        self.client(id).ok_or(Error::OAuth("invalid_client"))
    }

    fn available_scopes(&self) -> BTreeSet<String> {
        let mut scopes = BTreeSet::from(["profile".to_owned(), "offline_access".to_owned()]);
        for (id, plugin) in self.registry().iter() {
            for route in &plugin.manifest.routes {
                scopes.insert(route.scope(id));
            }
        }
        scopes.extend(self.managed.scopes());
        scopes
    }

    pub(crate) fn validate_scope(
        &self,
        client: &Client,
        requested: Option<&str>,
    ) -> Result<String> {
        let available = self.available_scopes();
        let mut scopes = BTreeSet::new();
        for scope in requested.unwrap_or("profile").split(' ') {
            if !available.contains(scope) || !client.scopes.iter().any(|s| s == scope) {
                return Err(Error::OAuth("invalid_scope"));
            }
            scopes.insert(scope);
        }
        if scopes.len() == 1 && scopes.contains("offline_access") {
            return Err(Error::OAuth("invalid_scope"));
        }
        Ok(scopes.into_iter().collect::<Vec<_>>().join(" "))
    }
}

async fn metadata(State(app): State<Shared>) -> Json<Value> {
    let issuer = &app.cfg.issuer;
    Json(json!({
        "issuer":issuer,
        "route_endpoint":app.gateway.endpoint,
        "route_server_name":app.cfg.server_name(),
        "route_ca_der":app.gateway.public_ca,
        "route_major":1,
        "authorization_endpoint":format!("{issuer}/oauth/authorize"),
        "token_endpoint":format!("{issuer}/oauth/token"),
        "revocation_endpoint":format!("{issuer}/oauth/revoke"),
        "device_authorization_endpoint":format!("{issuer}/oauth/device/code"),
        "response_types_supported":["code"],
        "grant_types_supported":["authorization_code","refresh_token",DEVICE_GRANT],
        "token_endpoint_auth_methods_supported":["none"],
        "revocation_endpoint_auth_methods_supported":["none"],
        "scopes_supported":app.available_scopes(),
        "code_challenge_methods_supported":["S256"]
    }))
}
