//! Re-export of the outbound OAuth client (`client_credentials` grant
//! with optional `private_key_jwt` client assertion). The implementation
//! lives in [`axess_factors::outbound_oauth_client`], co-located with
//! the JWT signing primitives and shared secret types it depends on;
//! see that module for the full documentation.

pub use axess_factors::outbound_oauth_client::{
    ClientAuthMethod, OAuthClientError, OutboundOAuthClient,
};

/// The signer of [`ClientAuthMethod::PrivateKeyJwt`], the stored shape of its
/// settings, and why one could not be built.
pub use axess_factors::client_assertion::{
    ClientAssertionError, ClientAssertionSigner, SignerSpec,
};

/// The algorithm a [`ClientAssertionSigner`] signs with.
pub use axess_factors::jwt::Algorithm;

/// The policy of [`OutboundOAuthClient::new_screened`], why it refused a
/// token URL, and the settings of
/// [`OutboundOAuthClient::with_client_settings`].
pub use axess_factors::egress::{ClientSettings, EgressPolicy, EgressRefusal};
