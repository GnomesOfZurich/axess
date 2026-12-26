//! External identity providers: the code that ties the protocol primitives
//! of [`axess_factors`] to the authentication service.
//!
//! - OAuth provider registry
#![cfg_attr(feature = "oauth", doc = "([`oauth::OAuthProviderRegistry`]):")]
#![cfg_attr(not(feature = "oauth"), doc = "(`oauth::OAuthProviderRegistry`):")]
//!   the OAuth providers configured on one `AuthnService`.
//! - Per-tenant OAuth providers
#![cfg_attr(feature = "oauth", doc = "([`oauth_tenant`]):")]
#![cfg_attr(not(feature = "oauth"), doc = "(`oauth_tenant`):")]
//!   a tenant's own IdP, looked up by `(tenant, name)` at request time.
//! - LDAP health check
#![cfg_attr(feature = "ldap", doc = "([`ldap`]):")]
#![cfg_attr(not(feature = "ldap"), doc = "(`ldap`):")]
//!   `HealthCheck` for `LdapProviderConfig`.
//! - Back-channel and front-channel logout
#![cfg_attr(
    feature = "oauth",
    doc = "([`backchannel_logout`], [`frontchannel_logout`]):"
)]
#![cfg_attr(
    not(feature = "oauth"),
    doc = "(`backchannel_logout`, `frontchannel_logout`):"
)]
//!   logouts the IdP starts.
//!
//! Each submodule has its own feature. The protocol primitives themselves
//! (OAuth ceremony, JWT verifier, LDAP bind, PKCE) are in [`axess_factors`].

#[cfg(feature = "oauth")]
pub mod backchannel_logout;
#[cfg(feature = "oauth")]
pub mod frontchannel_logout;
#[cfg(feature = "ldap")]
pub mod ldap;
#[cfg(feature = "oauth")]
mod log_field;
#[cfg(feature = "oauth")]
pub(crate) mod logout_note;
#[cfg(feature = "oauth")]
pub mod oauth;
#[cfg(feature = "oauth")]
pub mod oauth_tenant;
#[cfg(feature = "oauth")]
pub mod replay_log;
#[cfg(feature = "oauth")]
pub mod sid_map;
#[cfg(feature = "oauth")]
pub mod sid_store;
#[cfg(all(feature = "oauth", feature = "valkey"))]
pub mod valkey_logout;
