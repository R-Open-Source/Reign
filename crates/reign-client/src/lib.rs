// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 AyasukaRan. See ROUTE-EXCEPTION for the Route linking permission.

//! Use NativeClient for first-party Route login. Set default-features = false
//! to leave out browser, HTTP client, callback server and CLI dependencies.
//! Keep refresh tokens in the operating system's credential store.
#[cfg(feature = "browser-oauth")]
mod browser;
#[cfg(feature = "browser-oauth")]
pub use browser::ReignClient;
mod directory;
mod native;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
pub use directory::{DirectoryCheckpoint, DirectoryOptions};
pub use native::{Consent, NativeClient, NativeLogin, PairingCandidate, Permission, TrustedServer};
pub use oauth2::{TokenResponse, basic::BasicTokenResponse as Tokens};
pub use reign_link::{ConnectionLink, DeviceLink, ServerLink, device_public_key};
pub use route;
use serde::Deserialize;

#[derive(Deserialize)]
pub struct Profile {
    pub issuer: String,
    pub sub: String,
    pub username: String,
    pub display_name: String,
}

#[cfg(doctest)]
#[doc=include_str!("../../../docs/native-login.md")]
mod login_examples {}
