//! [`OAuthProviderBuilder`]: the settings of a discovered provider, checked
//! together by [`build`](OAuthProviderBuilder::build).
//!
//! Every `with_*` method records what was asked for and returns the builder;
//! none of them looks at another. [`build`](OAuthProviderBuilder::build) is
//! the one place the settings meet: it checks the FAPI profile's demands,
//! resolves DPoP, resolves the JWS policy and holds the ID-token one to the
//! algorithms the IdP advertises, checks the transport
//! and the egress policy of every endpoint a setter named, and puts the mTLS
//! endpoint aliases in place last. The same calls in any order therefore
//! give the same provider, or the same refusal, and nothing reaches a request
//! before the check:
//!
//! ```text
//! let provider = OAuthProviderConfig::discover(...).await?
//!     .with_scopes(vec!["openid".into(), "email".into()])
//!     .with_ceremony_timeout(Duration::from_secs(900))
//!     .with_par_endpoint("https://idp.example/par")
//!     .with_allowed_post_logout_redirect_uris(["https://app.example/logout"])
//!     .build()?;
//! ```

use super::OAuthProviderConfig;
use super::fapi_profile;
use crate::client_assertion::ClientAssertionSigner;
use crate::jwt::policy::JwsPolicy;
use crate::oauth::types::{
    DPOP_SIGNING_ALGS, DpopAlgorithm, DpopAlgorithms, FapiConfig, OAuthError, SenderConstraint,
};
use openidconnect::core::CoreJwsSigningAlgorithm;

/// What the caller asked for about DPoP. Resolved against the IdP's
/// advertisement and the FAPI profile by [`resolve_dpop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DpopPolicy {
    /// On when the IdP advertises DPoP, off when it does not.
    Advertised,
    /// Off: [`OAuthProviderBuilder::without_dpop`].
    Off,
    /// On, and refused when nothing provides it:
    /// [`OAuthProviderBuilder::with_dpop`].
    Required,
}

/// A discovered provider and the settings asked of it, not yet checked
/// against each other.
///
/// Returned by [`OAuthProviderConfig::discover`] and
/// [`OAuthProviderConfig::discover_with_private_key_jwt`]. Every `with_*`
/// method returns the builder, whatever it sets; [`build`](Self::build)
/// checks the settings together and returns the provider. The order of the
/// calls never matters.
pub struct OAuthProviderBuilder {
    /// The provider as discovery found it, carrying the settings no rule
    /// constrains (scopes, timeouts, the clock, the RNG, the logout
    /// settings). The fields the rules below decide are written by
    /// [`build`](Self::build) only.
    base: OAuthProviderConfig,
    signer: Option<ClientAssertionSigner>,
    dpop: DpopPolicy,
    dpop_algorithm: Option<DpopAlgorithm>,
    id_token_pin: Option<JwsPolicy>,
    client_secret_id_tokens: bool,
    fapi: Option<FapiConfig>,
    par_endpoint: Option<String>,
    revocation_endpoint: Option<String>,
    end_session_endpoint: Option<String>,
    device_authorization_endpoint: Option<String>,
}

impl std::fmt::Debug for OAuthProviderBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthProviderBuilder")
            .field("name", &self.base.name)
            .field("dpop", &self.dpop)
            .field("dpop_algorithm", &self.dpop_algorithm)
            .field("fapi", &self.fapi)
            .field("id_token_pin", &self.id_token_pin)
            .field("client_secret_id_tokens", &self.client_secret_id_tokens)
            .field("private_key_jwt", &self.signer.is_some())
            .finish_non_exhaustive()
    }
}

impl OAuthProviderBuilder {
    /// The builder over what discovery found.
    pub(super) fn discovered(base: OAuthProviderConfig) -> Self {
        Self {
            base,
            signer: None,
            dpop: DpopPolicy::Advertised,
            dpop_algorithm: None,
            id_token_pin: None,
            client_secret_id_tokens: false,
            fapi: None,
            par_endpoint: None,
            revocation_endpoint: None,
            end_session_endpoint: None,
            device_authorization_endpoint: None,
        }
    }

    /// Override the default scopes.
    #[must_use]
    pub fn with_scopes(mut self, scopes: Vec<String>) -> Self {
        self.base.scopes = scopes;
        self
    }

    /// Require every back-channel logout token to carry the `typ` header
    /// `logout+jwt` (OpenID Connect Back-Channel Logout 1.0, section 2.4).
    ///
    /// By default a token is taken when its `typ` is `logout+jwt`, `JWT` or
    /// `Logout` (any case, with or without `application/`), or when it has
    /// none, because IdPs in the field send all of those. Only the types of
    /// other tokens signed by the same key (`dpop+jwt`, `at+jwt`) are
    /// refused. Turn this on for an IdP known to send the explicit type, and
    /// a token with another `typ` or none is refused too.
    #[must_use]
    pub fn with_required_logout_typ(mut self) -> Self {
        self.base.require_logout_typ = true;
        self
    }

    /// Whether the provider will require the `typ` header `logout+jwt` of a
    /// back-channel logout token: what
    /// [`with_required_logout_typ`](Self::with_required_logout_typ) turned
    /// on. There is no way to turn it off again.
    #[must_use]
    pub fn requires_logout_typ(&self) -> bool {
        self.base.require_logout_typ
    }

    /// Verify ID tokens, logout tokens and JARM responses under `policy`:
    /// its algorithms alone, and RSA keys of at least its floor. Name the
    /// client registration's `id_token_signed_response_alg` (OIDC Core
    /// 3.1.3.7 step 7 asks for the default, `RS256`, or the algorithm the
    /// client registered): `JwsPolicy::new([Algorithm::RS256])`.
    ///
    /// Without it the provider verifies under
    /// [`JwsPolicy::default()`](crate::jwt::policy::JwsPolicy::default)
    /// (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`,
    /// `ES384`, RSA keys of at least 2048 bits). Either way an ID token
    /// verifies only under an algorithm of the policy that the IdP also
    /// advertises for ID tokens, never under the advertised list alone, and
    /// an RSA key of the IdP's set under the floor verifies none of the
    /// three. `EdDSA` is in no default: name it for an IdP that signs with
    /// Ed25519.
    ///
    /// Under the FAPI profile ([`with_fapi`](Self::with_fapi)) the provider
    /// verifies under the algorithms both the pin and the profile's
    /// `jws_policy` hold, with the higher RSA floor: a pin narrows the
    /// profile and never widens it. A second call replaces the first.
    ///
    /// [`build`](Self::build) refuses a pin the profile shares nothing with,
    /// and a policy that shares no algorithm with the ones the IdP
    /// advertises for ID tokens.
    ///
    /// ID tokens are verified by `openidconnect` on `rsa` 0.9, which reads
    /// no RSA key over 4096 bits, whatever the backend: an RSA key of the
    /// IdP's set over 4096 bits is dropped from the ID-token verifier with a
    /// warning, and [`build`](Self::build) refuses a policy whose RSA floor
    /// is above 4096 bits while an RSA algorithm the IdP advertises is left
    /// for ID tokens. Logout tokens and JARM responses verify through
    /// `jsonwebtoken` and read RSA keys up to
    /// [`MAX_RSA_BITS`](crate::jwt::policy::MAX_RSA_BITS).
    #[must_use]
    pub fn with_id_token_policy(mut self, policy: JwsPolicy) -> Self {
        self.id_token_pin = Some(policy);
        self
    }

    /// Also verify ID tokens the IdP signs with `HS256`, `HS384` or `HS512`,
    /// keyed by the client secret (OpenID Connect Core 1.0 section 10.1):
    /// those of the three it advertises in
    /// `id_token_signing_alg_values_supported`.
    ///
    /// Off by default. No [`JwsPolicy`] holds a symmetric algorithm, so
    /// without this call such an ID token is refused, and a provider whose
    /// IdP advertises only symmetric algorithms is not built. Such a token
    /// shows only that its signer holds the client secret, which the client
    /// and the IdP share: call this for an IdP that signs ID tokens with no
    /// key pair. Logout tokens and JARM responses still verify under the
    /// JWS policy alone.
    ///
    /// [`build`](Self::build) refuses it for a provider that holds no client
    /// secret, or an empty one: under the FAPI profile, with a
    /// `private_key_jwt` signer, or discovered with an empty secret.
    ///
    /// openidconnect 4.1.0, the release axess builds against, panics instead
    /// of returning an error when it checks an `HS256`, `HS384` or `HS512`
    /// signature whose length differs from the hash's output. With this call
    /// an ID token carrying such a signature makes the call that verifies it,
    /// at login or on a refresh, panic rather than refuse the token. ID
    /// tokens come only from the token endpoint, so only the IdP, or an
    /// attacker who can break into the TLS connection to it, can send one.
    /// The fix is in openidconnect's source and in none of its releases.
    #[must_use]
    pub fn with_client_secret_id_tokens(mut self) -> Self {
        self.client_secret_id_tokens = true;
        self
    }

    /// Override the ceremony timeout (default: 10 minutes).
    #[must_use]
    pub fn with_ceremony_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.base.ceremony_timeout = timeout;
        self
    }

    /// Bind this provider's tokens to a DPoP key (RFC 9449), and refuse to
    /// build a provider that would not.
    ///
    /// [`discover`](OAuthProviderConfig::discover) already turns DPoP on
    /// when the discovery document lists `ES384` or `ES256` (the algorithms
    /// axess signs proofs with) in `dpop_signing_alg_values_supported`, and
    /// leaves it off otherwise. This method makes it a requirement: [`build`](Self::build)
    /// refuses an IdP that does not advertise DPoP, at startup, instead of
    /// issuing Bearer tokens, unless the FAPI profile with
    /// [`SenderConstraint::DPoP`] binds the tokens anyway. It replaces an
    /// earlier [`without_dpop`](Self::without_dpop). Any client
    /// authentication works with it, a client secret included; the FAPI
    /// profile is not needed.
    ///
    /// What a bound provider does:
    ///
    /// * **Algorithm.** The proofs are signed `ES384`, by a P-384 key, when
    ///   the IdP lists `ES384`, and `ES256`, by a P-256 key, when it lists
    ///   only `ES256`. Under the FAPI profile they are always signed
    ///   `ES256`, which FAPI 2.0 permits: a caller's key on P-384 is refused
    ///   with [`OAuthError::DpopKeyAlgorithm`] before anything is sent.
    ///   [`dpop_algorithm`](crate::oauth::OAuthProvider::dpop_algorithm)
    ///   says which.
    /// * **Login.** `begin_oauth_login` makes a key for the login and keeps
    ///   it with the ceremony; the code exchange carries a proof signed by
    ///   it, the response must say `token_type` `DPoP`, and an access token
    ///   that is a JWT with a `cnf.jkt` must name the key there (one without
    ///   is taken: the binding may be known to the resource server by
    ///   introspection alone). The key comes back in
    ///   `OAuthClaims::dpop_key`.
    /// * **Every later call** with the tokens (refresh, userinfo, the
    ///   client credentials and device grants) takes the key in its `dpop`
    ///   argument (`dpop_key` on the service: `refresh_oauth_token`,
    ///   `fetch_userinfo`). A call given `None` is refused with
    ///   [`OAuthError::DpopKeyRequired`] before anything is sent, since a
    ///   bound token sent as Bearer is refused by a resource server that
    ///   checks the binding and taken by one that does not. Revocation is
    ///   sent either way, with a proof when given the key.
    /// * **Nonces.** A `use_dpop_nonce` refusal (RFC 9449 sections 8 and 9)
    ///   is answered once with a proof that echoes the server's nonce; no
    ///   other refusal is retried.
    ///
    /// **Keep the key for the tokens' life.** axess does not store it. Save
    /// `DpopKey::to_bytes`, which names the key's curve, beside the refresh
    /// token, as secret as the token itself, and restore it with
    /// `DpopKey::from_bytes` in whichever process refreshes: a key made
    /// afresh does not match the access tokens already issued.
    #[must_use]
    pub fn with_dpop(mut self) -> Self {
        self.dpop = DpopPolicy::Required;
        self
    }

    /// Send Bearer requests to an IdP that advertises DPoP: no request
    /// carries a proof and the tokens come back unbound.
    ///
    /// The setting for deployments whose resource servers accept only
    /// Bearer tokens. A DPoP-bound access token travels with the `DPoP`
    /// authorization scheme and a proof, which such a server refuses. It
    /// gives up what DPoP buys: a bearer token that leaks is usable by
    /// whoever holds it, where a bound one is useless without the key.
    /// Leave DPoP on wherever the resource servers take it.
    ///
    /// An IdP that does not advertise DPoP needs nothing: the provider is
    /// already unbound. [`build`](Self::build) refuses it under the FAPI
    /// profile with [`SenderConstraint::DPoP`], which requires DPoP. It
    /// replaces an earlier [`with_dpop`](Self::with_dpop).
    #[must_use]
    pub fn without_dpop(mut self) -> Self {
        self.dpop = DpopPolicy::Off;
        self
    }

    /// Sign this provider's DPoP proofs with `algorithm`, in place of the
    /// one [`build`](Self::build) chooses: `ES384` where the IdP lists it,
    /// else `ES256`, and `ES256` under the FAPI profile.
    ///
    /// The login's key signs every proof made with its tokens, those for a
    /// resource server included, so its algorithm is the one each resource
    /// server sees. Pin `ES256` where a resource server verifies only
    /// `ES256` proofs, as `DpopVerifyRequest`'s default set does.
    ///
    /// [`build`](Self::build) refuses a pin the IdP does not list in
    /// `dpop_signing_alg_values_supported`, and `ES384` under the FAPI
    /// profile, which FAPI 2.0 does not permit. A provider that binds no
    /// tokens to a DPoP key has no use for it. A second call replaces the
    /// first.
    #[must_use]
    pub fn with_dpop_algorithm(mut self, algorithm: DpopAlgorithm) -> Self {
        self.dpop_algorithm = Some(algorithm);
        self
    }

    /// Enable the FAPI 2.0 profile for this provider. A second call
    /// replaces the first.
    ///
    /// What [`build`](Self::build) then demands and does:
    ///
    /// * **No client secret.** FAPI 2.0 (Security Profile section 5.3.1.1)
    ///   lets the client authenticate by `private_key_jwt` or mTLS only. The
    ///   provider must hold a `private_key_jwt` signer
    ///   ([`with_private_key_jwt`](Self::with_private_key_jwt) or
    ///   [`discover_with_private_key_jwt`](OAuthProviderConfig::discover_with_private_key_jwt)),
    ///   or `sender_constraint` must be [`SenderConstraint::Mtls`], whose
    ///   certificate authenticates the client (`tls_client_auth`). Any secret
    ///   the provider was discovered with is dropped, so no request it makes
    ///   (PAR, the code exchange, the refresh, revocation,
    ///   `client_credentials`, the device grant) carries one, in the form or
    ///   in a Basic header.
    /// * **Sender-constrained tokens.** With [`SenderConstraint::DPoP`]
    ///   the provider binds its tokens to a DPoP key exactly as
    ///   [`with_dpop`](Self::with_dpop) describes, whether or not the IdP
    ///   advertises DPoP, and [`without_dpop`](Self::without_dpop) is
    ///   refused; the pushed authorization request names the key too
    ///   (`dpop_jkt`). With [`SenderConstraint::Mtls`] DPoP is off and
    ///   [`with_dpop`](Self::with_dpop) is refused; the certificate and key
    ///   are loaded into the HTTP client, and the server's
    ///   `mtls_endpoint_aliases` replace the token, userinfo, revocation and
    ///   PAR endpoints it lists, including one a setter named.
    /// * **PAR** is required: the provider must have a PAR endpoint, from
    ///   discovery or [`with_par_endpoint`](Self::with_par_endpoint).
    /// * **ID tokens** must live no longer than
    ///   `max_id_token_lifetime`, carry no `nbf` more than 60 seconds
    ///   in the future, and be signed under `jws_policy` (`PS256`, `ES256`,
    ///   `EdDSA`, RSA keys of at least 2048 bits, by default), narrowed by
    ///   [`with_id_token_policy`](Self::with_id_token_policy) and by the
    ///   algorithms the IdP advertises. Logout tokens and JARM responses are
    ///   held to the same policy.
    /// * **The client assertion** of a `private_key_jwt` signer is signed
    ///   with an algorithm of `jws_policy`, by an RSA key of at least its
    ///   floor: a signer under `RS256` or `ES384`, or with a smaller key, is
    ///   refused.
    /// * **JARM** when `require_jarm` is set: authorization requests ask for
    ///   `response_mode=jwt` and the callback is finished with the response
    ///   JWT; a plain callback is refused.
    #[must_use]
    pub fn with_fapi(mut self, config: FapiConfig) -> Self {
        self.fapi = Some(config);
        self
    }

    /// Set the PAR endpoint (RFC 9126), in place of the one discovery found.
    ///
    /// Only needed if the IdP doesn't advertise it in OIDC discovery metadata.
    /// [`build`](Self::build) refuses a URL that is not HTTPS (plain HTTP to
    /// a loopback host aside), or that the egress policy discovery ran under
    /// refuses.
    #[must_use]
    pub fn with_par_endpoint(mut self, url: impl Into<String>) -> Self {
        self.par_endpoint = Some(url.into());
        self
    }

    /// Set the OAuth 2.0 token revocation endpoint (RFC 7009), in place of
    /// the one discovery found.
    ///
    /// Only needed when the IdP exposes a revocation endpoint but does
    /// not advertise it in the standard OIDC discovery metadata under
    /// the `revocation_endpoint` field; `revoke_token` otherwise answers
    /// `Config("...does not include a revocation_endpoint")`.
    /// [`build`](Self::build) refuses a URL that is not HTTPS, or that the
    /// egress policy discovery ran under refuses.
    #[must_use]
    pub fn with_revocation_endpoint(mut self, url: impl Into<String>) -> Self {
        self.revocation_endpoint = Some(url.into());
        self
    }

    /// Set the OIDC RP-Initiated Logout endpoint (`end_session_endpoint`),
    /// in place of the one discovery found.
    ///
    /// Same rationale as [`with_revocation_endpoint`](Self::with_revocation_endpoint):
    /// many IdPs expose the endpoint without advertising it in
    /// discovery, so [`build_end_session_url`](crate::oauth::OAuthProvider::build_end_session_url)
    /// returns `None` until the URL is supplied. [`build`](Self::build)
    /// refuses a URL that is not HTTPS, or that the egress policy discovery
    /// ran under refuses.
    #[must_use]
    pub fn with_end_session_endpoint(mut self, url: impl Into<String>) -> Self {
        self.end_session_endpoint = Some(url.into());
        self
    }

    /// Configure the set of `post_logout_redirect_uri` values accepted by
    /// [`build_end_session_url`](crate::oauth::OAuthProvider::build_end_session_url). Each entry must match exactly (no glob /
    /// substring matching); values not in the list are dropped (with a
    /// warning) before being passed to the IdP, defeating phishing chains
    /// where an attacker tricks a user-controlled redirect parameter through
    /// the logout flow.
    ///
    /// The list is empty by default and an empty list forwards nothing: a
    /// provider that exposes a logout link with a redirect parameter must
    /// list the destinations it accepts here, and each must also be
    /// registered at the IdP.
    #[must_use]
    pub fn with_allowed_post_logout_redirect_uris(
        mut self,
        uris: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.base.allowed_post_logout_redirect_uris = uris.into_iter().map(Into::into).collect();
        self
    }

    /// Set the device authorization endpoint URL (RFC 8628).
    ///
    /// Needed only where the IdP's metadata does not name the endpoint
    /// (`device_authorization_endpoint`, RFC 8628 section 4); it replaces the
    /// one the metadata names, but not the mTLS alias that the FAPI profile
    /// uses with a client certificate. [`build`](Self::build) refuses a URL
    /// that is not HTTPS, or that the egress policy discovery ran under
    /// refuses.
    #[must_use]
    pub fn with_device_authorization_endpoint(mut self, url: impl Into<String>) -> Self {
        self.device_authorization_endpoint = Some(url.into());
        self
    }

    /// Authenticate to the IdP by `private_key_jwt` (RFC 7523) instead of a
    /// client secret. A second call replaces the first.
    ///
    /// Every request that proves the client's identity (the code exchange,
    /// the refresh, the pushed authorization request, revocation and
    /// `client_credentials`) then carries a fresh signed `client_assertion`
    /// and no `client_secret`; any secret the provider was discovered with
    /// is dropped. The assertion's `jti` comes from the provider's RNG
    /// ([`with_rng`](Self::with_rng)) and its `iat`/`exp` from its clock
    /// ([`with_clock`](Self::with_clock)). It is what the FAPI profile asks
    /// of a client that does not authenticate by mTLS: DPoP and mTLS
    /// constrain the tokens, the assertion authenticates the client, and
    /// under the profile the assertion names the issuer as its audience
    /// unless the signer fixed one.
    #[must_use]
    pub fn with_private_key_jwt(mut self, signer: ClientAssertionSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Swap the random source behind the `jti` of client assertions.
    /// Defaults to [`SystemRng`](axess_rng::SystemRng); pass a seeded
    /// `MockRng` under DST.
    #[must_use]
    pub fn with_rng(mut self, rng: std::sync::Arc<dyn axess_rng::SecureRng>) -> Self {
        self.base.rng = rng;
        self
    }

    /// Swap the clock behind every time-bound decision the provider makes:
    /// ID-token `exp` and `iat` (inside `openidconnect`), the FAPI `nbf`
    /// check, back-channel logout token lifetimes, and the JWKS refresh
    /// debounce. Defaults to [`SystemClock`](axess_clock::SystemClock).
    /// Pass a `MockClock` under DST so all of them are deterministic.
    #[must_use]
    pub fn with_clock(mut self, clock: std::sync::Arc<dyn axess_clock::Clock>) -> Self {
        self.base.jwks_cache = self.base.jwks_cache.with_clock(clock.clone());
        self.base.clock = clock;
        self
    }

    /// Check the settings together and return the provider.
    ///
    /// The one place the settings meet, so the order of the `with_*` calls
    /// never matters:
    ///
    /// 1. Each endpoint a setter named must be HTTPS (plain HTTP to a
    ///    loopback host aside) and pass the egress policy discovery ran under,
    ///    as every endpoint the discovery document names did, and replaces
    ///    the discovered one. A host that is an address in a reserved range
    ///    is refused here; a host name is screened at connect.
    /// 2. Under the FAPI profile, the provider must have a PAR endpoint and
    ///    authenticate by `private_key_jwt` or mTLS; any client secret is
    ///    dropped, as it is whenever a `private_key_jwt` signer is set.
    /// 3. DPoP is resolved: the profile's sender constraint, then
    ///    [`with_dpop`](Self::with_dpop) or
    ///    [`without_dpop`](Self::without_dpop), then the IdP's
    ///    advertisement. A setting the profile contradicts is refused. A
    ///    bound provider signs with the algorithm of
    ///    [`with_dpop_algorithm`](Self::with_dpop_algorithm), or else
    ///    `ES256` under the profile, and outside it `ES384` when the IdP
    ///    lists it, else `ES256`.
    /// 4. The JWS policy is the pin, the profile's `jws_policy`, the
    ///    algorithms both hold, or [`JwsPolicy::default()`]; an ID token
    ///    verifies under those of its algorithms that the IdP advertises,
    ///    and with
    ///    [`with_client_secret_id_tokens`](Self::with_client_secret_id_tokens)
    ///    under the `HS*` ones it advertises too.
    /// 5. Under mTLS the certificate is loaded and the advertised
    ///    `mtls_endpoint_aliases` replace the endpoints they name, last, so
    ///    no endpoint setting moves a request off the certificate-bound
    ///    endpoint.
    ///
    /// Reads the mTLS certificate and key files synchronously; call it at
    /// startup, not on a request path.
    ///
    /// # Errors
    ///
    /// [`OAuthError::Config`] naming the first rule that fails: an endpoint
    /// that is not secure or that the egress policy refuses; under FAPI no
    /// PAR endpoint, a client that would authenticate by a secret, or a
    /// client assertion signed outside the profile's `jws_policy`; a DPoP
    /// setting the profile
    /// contradicts, or [`with_dpop`](Self::with_dpop) for an IdP that does
    /// not advertise DPoP; a
    /// [`with_dpop_algorithm`](Self::with_dpop_algorithm) pin the IdP does
    /// not list, or `ES384` under the profile; an algorithm list that is
    /// empty or names an
    /// algorithm that is not an asymmetric one this provider verifies, a
    /// pin the profile shares nothing with, or a policy that shares no
    /// algorithm with the ones the IdP advertises for ID tokens;
    /// [`with_client_secret_id_tokens`](Self::with_client_secret_id_tokens)
    /// for a provider without a client secret; mTLS files
    /// that cannot be read or parsed, or an advertised mTLS alias that is
    /// not a secure URL.
    pub fn build(self) -> Result<OAuthProviderConfig, OAuthError> {
        let Self {
            mut base,
            signer,
            dpop,
            dpop_algorithm,
            id_token_pin,
            client_secret_id_tokens,
            fapi,
            par_endpoint,
            revocation_endpoint,
            end_session_endpoint,
            device_authorization_endpoint,
        } = self;

        for (url, slot, what) in [
            (
                par_endpoint,
                &mut base.par_endpoint,
                "pushed_authorization_request_endpoint",
            ),
            (
                revocation_endpoint,
                &mut base.revocation_endpoint,
                "revocation_endpoint",
            ),
            (
                end_session_endpoint,
                &mut base.end_session_endpoint,
                "end_session_endpoint",
            ),
            (
                device_authorization_endpoint,
                &mut base.device_authorization_endpoint,
                "device_authorization_endpoint",
            ),
        ] {
            if let Some(url) = url {
                super::endpoint::require_secure(Some(&url), what)?;
                base.egress
                    .check_url(&url, what)
                    .map_err(|e| OAuthError::Config(e.to_string()))?;
                *slot = Some(url);
            }
        }

        if let Some(fapi) = &fapi {
            fapi_profile::check_client_and_par(fapi, signer.as_ref(), base.par_endpoint.is_some())?;
        }
        // The assertion names the signer's client id as `iss` and `sub`,
        // and every request names the provider's: two ids are a client the
        // IdP would refuse on every request.
        if let Some(signer) = &signer
            && signer.client_id() != base.client_id.as_str()
        {
            return Err(OAuthError::Config(
                "the private_key_jwt signer's client id is not the provider's client id"
                    .to_string(),
            ));
        }
        if signer.is_some() || fapi.is_some() {
            base.client_secret = None;
        }
        base.client_assertion = signer;
        if client_secret_id_tokens
            && base
                .client_secret
                .as_ref()
                .is_none_or(|secret| secret.secret().is_empty())
        {
            return Err(OAuthError::Config(
                "with_client_secret_id_tokens: the provider holds no client secret to check an \
                 HS256, HS384 or HS512 ID token with; the FAPI profile and a private_key_jwt \
                 signer drop it"
                    .to_string(),
            ));
        }

        let constraint = fapi.as_ref().map(|f| &f.sender_constraint);
        base.dpop = resolve_dpop(dpop, dpop_algorithm, base.dpop_advertised, constraint)?;
        (base.jws_policy, base.id_token_algs) = resolve_jws_policies(
            id_token_pin.as_ref(),
            fapi.as_ref(),
            base.metadata.id_token_signing_alg_values_supported(),
            client_secret_id_tokens,
        )?;

        if let Some(SenderConstraint::Mtls {
            client_cert_path,
            client_key_path,
        }) = constraint
        {
            base.http_client =
                fapi_profile::mtls_client(&base.egress, client_cert_path, client_key_path)?;
            base.use_mtls_aliases()?;
        }
        base.fapi = fapi;
        Ok(base)
    }
}

/// The algorithm the provider's DPoP proofs are signed with, or `None` when
/// it binds no tokens to a DPoP key, from what the caller asked for (the
/// policy and the pin of `with_dpop_algorithm`), the algorithms the IdP
/// advertises for DPoP, and the FAPI profile's sender constraint. A bound
/// provider signs with the pin, which must be one the IdP lists, or `ES256`
/// under the profile; without a pin, it signs as [`dpop_binding`] chooses.
pub(super) fn resolve_dpop(
    policy: DpopPolicy,
    pin: Option<DpopAlgorithm>,
    advertised: Option<DpopAlgorithms>,
    constraint: Option<&SenderConstraint>,
) -> Result<Option<DpopAlgorithm>, OAuthError> {
    let Some(chosen) = dpop_binding(policy, advertised, constraint)? else {
        return Ok(None);
    };
    let Some(pin) = pin else {
        return Ok(Some(chosen));
    };
    if constraint.is_some_and(SenderConstraint::binds_dpop) {
        if pin == super::dpop::FAPI_ALGORITHM {
            return Ok(Some(pin));
        }
        return Err(OAuthError::Config(format!(
            "with_dpop_algorithm({}): the FAPI profile signs DPoP proofs {}, and FAPI 2.0 does \
             not permit {}",
            pin.name(),
            super::dpop::FAPI_ALGORITHM.name(),
            pin.name()
        )));
    }
    if advertised.is_some_and(|set| set.contains(pin)) {
        return Ok(Some(pin));
    }
    Err(OAuthError::Config(format!(
        "with_dpop_algorithm({}): the IdP's discovery document does not list it in \
         dpop_signing_alg_values_supported",
        pin.name()
    )))
}

/// Whether the provider binds its tokens to a DPoP key, and if so the
/// algorithm it signs with when nothing is pinned, from the policy, the
/// algorithms the IdP advertises and the FAPI profile's sender constraint.
/// The profile's constraint decides when there is one, and its proofs are
/// signed `ES256`; a policy it contradicts is refused rather than
/// overridden. Outside the profile the client signs the stronger algorithm
/// advertised.
fn dpop_binding(
    policy: DpopPolicy,
    advertised: Option<DpopAlgorithms>,
    constraint: Option<&SenderConstraint>,
) -> Result<Option<DpopAlgorithm>, OAuthError> {
    let advertised = advertised.map(super::dpop::client_algorithm);
    match (constraint, policy) {
        (Some(c), DpopPolicy::Off) if c.binds_dpop() => Err(OAuthError::Config(
            "the FAPI profile with SenderConstraint::DPoP requires DPoP; without_dpop would \
             send its tokens unbound"
                .to_string(),
        )),
        (Some(c), _) if c.binds_dpop() => Ok(Some(super::dpop::FAPI_ALGORITHM)),
        (Some(_), DpopPolicy::Required) => Err(OAuthError::Config(
            "the FAPI profile binds this provider's tokens by mTLS; with_dpop would add a \
             second binding the profile did not ask for"
                .to_string(),
        )),
        (Some(_), _) | (None, DpopPolicy::Off) => Ok(None),
        (None, DpopPolicy::Advertised) => Ok(advertised),
        (None, DpopPolicy::Required) => advertised.map(Some).ok_or_else(|| {
            OAuthError::Config(format!(
                "with_dpop: the IdP does not advertise DPoP with {}: its discovery document \
                 has no dpop_signing_alg_values_supported listing one",
                DPOP_SIGNING_ALGS
                    .iter()
                    .map(DpopAlgorithm::name)
                    .collect::<Vec<_>>()
                    .join(" or ")
            ))
        }),
    }
}

/// The JWS policy of the issuer's tokens, and the algorithms of its ID
/// tokens.
///
/// The first is the pin, the profile's `jws_policy`, or, with both, the
/// algorithms both hold under the higher RSA floor: a pin narrows the
/// profile and never widens it, and one the profile shares nothing with is
/// refused. With neither it is [`JwsPolicy::default()`]. The second is the
/// first's algorithms that `advertised`, the IdP's
/// `id_token_signing_alg_values_supported`, names, then with
/// `client_secret` the `HS*` ones it names, and is refused when empty.
pub(super) fn resolve_jws_policies(
    pin: Option<&JwsPolicy>,
    fapi: Option<&FapiConfig>,
    advertised: &[CoreJwsSigningAlgorithm],
    client_secret: bool,
) -> Result<(JwsPolicy, Vec<CoreJwsSigningAlgorithm>), OAuthError> {
    let pin = pin.copied();
    let profile = fapi.map(|f| f.jws_policy);
    let policy = match (pin, profile) {
        (Some(pin), Some(profile)) => pin.intersect(&profile).map_err(|_| {
            OAuthError::Config(format!(
                "the ID token policy ({pin}) shares no algorithm with the FAPI profile's \
                 jws_policy ({profile})"
            ))
        })?,
        (pin, profile) => pin.or(profile).unwrap_or_default(),
    };
    let id_token = fapi_profile::id_token_algorithms(&policy, advertised, client_secret)?;
    Ok((policy, id_token))
}

#[cfg(test)]
mod tests;
