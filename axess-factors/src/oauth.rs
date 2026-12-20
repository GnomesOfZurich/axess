//! OAuth 2.0 / OpenID Connect relying party support (`oauth` feature): the
//! [`OAuthProvider`] trait, [`OAuthProviderConfig`], its implementation on
//! openidconnect, built by [`OAuthProviderBuilder`], the device flow, DPoP
//! (RFC 9449) and the FAPI 2.0 profile (`fapi` feature).
//!
//! Provides federated authentication via external identity providers (Google,
//! GitHub, Microsoft, enterprise IdPs). The flow is:
//!
//! 1. `AuthnService::begin_oauth_login`: generates an authorization URL with
//!    PKCE, state, and nonce. Redirect the user's browser there.
//! 2. The IdP authenticates the user and redirects back with an authorization code.
//! 3. `RequestAuthnService::finish_oauth_login`: exchanges the code for tokens,
//!    validates the ID token, and returns the OIDC claims. The application maps
//!    these to a local user and completes the session.
//!
//! # Token refresh
//!
//! If the IdP returned a refresh token (e.g. `offline_access` scope was
//! requested), use `ScopedOAuth::refresh_oauth_token` to exchange it for
//! new tokens without re-authenticating the user. Pass the subject the login
//! recorded: a refresh response for any other subject is refused.
//!
//! # Deterministic simulation testing
//!
//! Under the `testing` feature, `MockOAuthProvider` simulates OIDC discovery and token exchange
//! without HTTP. Configure it with its `with_user` or `with_failure` builders.

mod chrono_bridge;
pub mod client_auth_probe;
#[cfg(any(test, feature = "testing"))]
pub mod mock;
pub mod provider;
pub mod types;

pub use client_auth_probe::{ClientAuthProbe, ProbeClientAuth, probe_client_authentication};
#[cfg(any(test, feature = "testing"))]
pub use mock::MockOAuthProvider;
pub use provider::dpop_verify::{
    DpopJtiCache, DpopVerified, DpopVerifyRequest, MemoryJtiCache, verify_dpop_proof,
};
pub use provider::{OAuthProviderBuilder, OAuthProviderConfig};
pub use types::OAuthProvider;
pub use types::*;

/// Re-export of [`crate::pkce`]. PKCE utilities live at the top of
/// `axess-factors` so they are accessible without the `oauth`
/// feature; this alias keeps `axess_factors::oauth::pkce` usable for
/// callers inside the OAuth surface.
pub use crate::pkce;

/// Extract a string array from a JSON value at the given key.
///
/// Public so `axess_core`'s `oauth.rs` shim can re-call it from the
/// same path adopters already use; consumers outside the provider
/// implementations shouldn't reach for it directly.
pub fn extract_string_array(value: &serde_json::Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}
