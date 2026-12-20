//! FAPI 2.0 Baseline Profile types: sender-constraint mechanisms,
//! Pushed Authorization Requests (RFC 9126), DPoP proofs (RFC 9449).

use super::dpop_key::DpopKey;
use crate::jwt::policy::JwsPolicy;
use serde::Deserialize;

/// Sender-constraint mechanism for FAPI 2.0.
///
/// FAPI 2.0 requires tokens to be bound to the client that requested them.
/// Choose one of these mechanisms based on your IdP and deployment topology.
#[derive(Debug, Clone)]
pub enum SenderConstraint {
    /// DPoP (RFC 9449): one key per login, a proof JWT on the token request
    /// and on every call made with the token. The key is P-256 and the
    /// proofs are signed `ES256`, which FAPI 2.0 permits, even where the
    /// server also lists `ES384`; a caller's key on P-384 is refused with
    /// [`OAuthError::DpopKeyAlgorithm`](crate::oauth::OAuthError::DpopKeyAlgorithm)
    /// before anything is sent. Preferred for browser-based and mobile
    /// clients.
    DPoP,
    /// MTLS (RFC 8705): the client certificate is presented on the TLS
    /// handshake of every request to the authorization server, and the client
    /// authenticates with it (`tls_client_auth`), so the provider needs no
    /// `private_key_jwt` signer and sends no client secret. The token, revocation, userinfo and PAR requests
    /// go to the `mtls_endpoint_aliases` the server advertises, when it
    /// advertises them. Preferred for server-to-server.
    Mtls {
        /// Path to the PEM-encoded client certificate.
        client_cert_path: String,
        /// Path to the PEM-encoded client private key.
        client_key_path: String,
    },
}

impl SenderConstraint {
    /// Whether this constraint binds tokens to a DPoP key: the one place
    /// that says the FAPI profile with [`DPoP`](Self::DPoP) implies DPoP.
    #[must_use]
    pub fn binds_dpop(&self) -> bool {
        matches!(self, Self::DPoP)
    }
}

/// FAPI 2.0 Baseline Profile configuration.
///
/// When applied to a provider via
/// [`OAuthProviderBuilder::with_fapi`](crate::oauth::OAuthProviderBuilder::with_fapi),
/// enforces:
/// - Mandatory PAR (authorization params sent server-to-server)
/// - Mandatory PKCE with S256 (already the default in axess)
/// - Client authentication by `private_key_jwt` or mTLS, never a client
///   secret: a provider that holds neither is refused
/// - Sender-constrained tokens (DPoP or MTLS): the token request carries the
///   proof or the client certificate, and a response whose `token_type` is
///   not what the constraint promises is refused
/// - JARM (JWT-secured authorization responses) when `require_jarm` is set
/// - Stricter token lifetimes (ID token `exp` ≤ 5 minutes)
/// - An ID token `nbf` no more than 60 seconds in the future, when present
/// - One JWS policy for every signature the profile covers: the ID token,
///   the back-channel logout token, the JARM response and the client
///   assertion
#[derive(Debug, Clone)]
pub struct FapiConfig {
    /// How tokens are bound to the client.
    pub sender_constraint: SenderConstraint,
    /// Require JWT-secured authorization responses (JARM). The authorization
    /// request then asks for `response_mode=jwt`, and the callback is
    /// finished with `finish_oauth_login_jarm`; the plain callback is
    /// refused.
    pub require_jarm: bool,
    /// Maximum allowed ID token lifetime, `exp - iat`. Default: five
    /// minutes. The claims are whole seconds, and a whole count is within a
    /// span exactly when it is within the span's whole seconds, so the cap is
    /// read as its whole seconds.
    pub max_id_token_lifetime: std::time::Duration,
    /// The algorithms, and the smallest RSA key, of every signature the
    /// profile covers: the ID token, the back-channel logout token, the JARM
    /// response and the client assertion. Default: [`JwsPolicy::fapi2()`],
    /// `PS256`, `ES256` and `EdDSA` with RSA keys of at least 2048 bits.
    /// Raise the floor of all four here ([`JwsPolicy::with_min_rsa_bits`]).
    /// A deployment against an IdP that cannot sign with those algorithms
    /// widens it here, knowingly: the profile does not accept `RS256`.
    ///
    /// To hold the IdP's tokens to the algorithm it signs with, pin them with
    /// [`with_id_token_policy`](crate::oauth::OAuthProviderBuilder::with_id_token_policy):
    /// the pin narrows this policy for the ID token, the logout token and the
    /// JARM response, and the client assertion stays under this policy.
    /// Narrowing this policy itself ([`JwsPolicy::restrict_to`]) narrows the
    /// client assertion too: a policy narrowed to the IdP's `PS256` refuses
    /// a client assertion signed `ES256`.
    ///
    /// An ID token verifies under those of its algorithms that the IdP
    /// advertises. A client assertion's RSA key is measured as
    /// [`ClientAssertionSigner::rsa_bits`](crate::client_assertion::ClientAssertionSigner::rsa_bits)
    /// gives it: exactly for a key read from PEM, and in whole bytes for one
    /// given as an `EncodingKey`.
    pub jws_policy: JwsPolicy,
}

impl Default for FapiConfig {
    fn default() -> Self {
        Self {
            sender_constraint: SenderConstraint::DPoP,
            require_jarm: false,
            max_id_token_lifetime: std::time::Duration::from_secs(300),
            jws_policy: JwsPolicy::fapi2(),
        }
    }
}

/// What a request needs to carry a DPoP proof: the key the token is bound to
/// and a source for the proof's `jti`.
///
/// The service makes one for each token request or protected-resource call
/// it sends for a DPoP provider and passes it in the `dpop` argument of the
/// [`OAuthProvider`](crate::oauth::OAuthProvider) methods. The provider reads
/// the time from its own clock.
#[derive(Clone, Copy)]
pub struct DpopSigner<'a> {
    /// The key the access token is (or will be) bound to.
    pub key: &'a DpopKey,
    /// Source of the 16 random bytes behind each proof's `jti`.
    pub rng: &'a dyn axess_rng::SecureRng,
}

impl std::fmt::Debug for DpopSigner<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopSigner")
            .field("key", self.key)
            .finish_non_exhaustive()
    }
}

/// The members of a verified JARM authorization response (JWT Secured
/// Authorization Response Mode): the JWT's signature, `iss`, `aud` and `exp`
/// have been checked, and these are its authorization-response parameters.
///
/// The `Debug` output redacts the authorization code and the `state`: the
/// code redeems for tokens and the `state` is the ceremony's CSRF value, and
/// an application that logs the verified response must not log either.
#[derive(Clone, PartialEq, Eq)]
pub struct JarmResponse {
    /// The `iss` claim, which the caller compares with the provider's issuer.
    pub iss: String,
    /// The authorization code, when the response is a success.
    pub code: Option<String>,
    /// The `state` the request carried.
    pub state: Option<String>,
    /// The `error` member, when the response is a refusal.
    pub error: Option<String>,
}

impl std::fmt::Debug for JarmResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JarmResponse")
            .field("iss", &self.iss)
            .field("code", &self.code.as_ref().map(|_| "[redacted]"))
            .field("state", &self.state.as_ref().map(|_| "[redacted]"))
            .field("error", &self.error)
            .finish()
    }
}

/// Response from a Pushed Authorization Request (RFC 9126).
#[derive(Debug, Clone, Deserialize)]
pub struct ParResponse {
    /// Opaque URI referencing the pushed authorization request.
    pub request_uri: String,
    /// Lifetime of the request_uri in seconds.
    pub expires_in: u64,
}

/// A DPoP proof and its associated public key thumbprint.
#[derive(Debug, Clone)]
pub struct DpopProof {
    /// The DPoP proof JWT to include in the `DPoP` header.
    pub proof_jwt: String,
    /// The JWK thumbprint of the ephemeral key (`jkt` for token binding).
    pub thumbprint: String,
}
