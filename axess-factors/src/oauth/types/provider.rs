//! `OAuthProvider` trait + session-key constants + `AuthUrlResult`.
//!
//! The trait is the hub of the OAuth/OIDC type surface: every adopter
//! impl (production [`OAuthProviderConfig`](super::super::OAuthProviderConfig)
//! and the mock) implements this surface, and every service-layer
//! ceremony method (`begin_oauth_login`, `finish_oauth_login`,
//! `complete_oauth_login`, `refresh_session`, …) consumes it.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::claims::{OAuthClaims, RefreshOutcome, UserInfoClaims};
use super::client_credentials::ClientCredentialsToken;
use super::device_flow::{DeviceAuthResponse, DeviceTokenOutcome};
use super::dpop_algorithm::DpopAlgorithm;
use super::dpop_key::DpopKey;
use super::error::OAuthError;
use super::fapi::{DpopProof, DpopSigner, FapiConfig, JarmResponse, ParResponse};
use super::login_options::OAuthLoginOptions;

/// OIDC Core 12.2: the ID token of a refresh response, when there is one,
/// names the subject of the session.
fn refresh_subject_check(
    outcome: RefreshOutcome,
    expected_subject: &str,
) -> Result<RefreshOutcome, OAuthError> {
    if let Some(claims) = &outcome.id_token_claims
        && claims.subject != expected_subject
    {
        return Err(OAuthError::IdTokenValidation(
            "refresh-response `sub` does not match the subject of the session".to_string(),
        ));
    }
    Ok(outcome)
}

/// Session-bag keys reserved by the OAuth ceremony. The `axess.`
/// prefix is reserved for library-internal use; adopter session-bag
/// writes must avoid this namespace.
pub mod keys {
    /// PKCE verifier stashed at `begin_oauth_login`, consumed at
    /// `finish_oauth_login` to prove the code exchange came from the
    /// same client.
    pub const PKCE_VERIFIER: &str = "axess.oauth.pkce_verifier";
    /// CSRF state token bound to the user agent; `finish_oauth_login`
    /// fails if the IdP returns a different `state` than this one.
    pub const CSRF_STATE: &str = "axess.oauth.csrf_state";
    /// OIDC `nonce` claim binding the ID token to this session.
    pub const NONCE: &str = "axess.oauth.nonce";
    /// Provider name (the key used in
    /// `axess_core::federation::oauth::OAuthProviderRegistry`).
    pub const PROVIDER: &str = "axess.oauth.provider";
    /// Provider's `issuer` URL: pinned at begin time and re-checked
    /// at finish so a switched-out provider can't complete the flow.
    pub const PROVIDER_ISSUER: &str = "axess.oauth.provider_issuer";
    /// Wall-clock time (RFC3339) the ceremony started; used to
    /// detect abandoned flows past the configured TTL.
    pub const STARTED: &str = "axess.oauth.started";
    /// Whom a ceremony is begun for, as `{"tenant": <id or null>,
    /// "provider_from_tenant": <bool>, "state": <the ceremony's state>}`,
    /// written by every begin: `begin_oauth_login` states `null`,
    /// `begin_oauth_login_in_tenant` the tenant with `false` (the global
    /// provider) and `begin_oauth_login_with_tenant_provider` with `true` (the
    /// provider is resolved from the tenant's configuration, by the callback
    /// too, from this key in the server-side session, never from the callback
    /// request). `finish_oauth_login` refuses a ceremony without it, or with
    /// one that names another `state`, removes it with the ceremony and keeps
    /// the tenant in [`CLAIM_LOCK`]. The key's name is the one 0.13 stored
    /// the tenant under.
    pub const CEREMONY_TENANT: &str = "axess.oauth.expected_tenant";

    /// The tenant provider an authenticated session logged in through:
    /// `{"provider": <name>, "tenant": <id>}`, written by
    /// `complete_oauth_login` for a login begun with
    /// `begin_oauth_login_with_tenant_provider` (the ceremony's own tenant
    /// binding is single-use and gone by then).
    /// `oauth_for_session` reads it so a refresh, a userinfo call, a
    /// revocation or a logout URL reaches the provider the login ran against.
    pub const LOGIN_TENANT: &str = "axess.oauth.login_tenant";

    /// The finished login stashed by `finish_oauth_login`, once the login
    /// attempt's audit row is written, and consumed atomically by
    /// `complete_oauth_login`, as one value: `{"lock", "tenant",
    /// "provider_from_tenant", "at", "issuer", "kind"}`.
    ///
    /// `lock` is the SHA-256 of the provider, the subject and the session's
    /// key, each behind its length, as URL-safe base64. Its match against
    /// the claims supplied to `complete_oauth_login` proves that the
    /// caller actually completed `finish_oauth_login` rather than
    /// fabricating a `User`/`OAuthClaims` pair to skip the OIDC verify.
    /// `tenant` is the tenant the login was begun for, compared with the
    /// resolved user's, or `null` for a login of no tenant. `at` is when the
    /// callback arrived, and a logout from the provider later than this
    /// refuses the completion; `issuer` and `kind` are those of the provider
    /// that handled it. A value that leaves one of them out is refused.
    /// Stored under the `axess.` namespace which the documentation
    /// reserves to library use.
    pub const CLAIM_LOCK: &str = "axess.oauth.claim_lock";

    /// The DPoP key of the login in flight, as the URL-safe base64 of its
    /// seed, stashed by `begin_oauth_login` for a provider that binds tokens
    /// to a DPoP key: the pushed authorization request names the key
    /// (`dpop_jkt`), and `finish_oauth_login` presents the same key at the
    /// token request. Cleared with the rest of the ceremony state.
    pub const DPOP_KEY: &str = "axess.oauth.dpop_key";

    /// The single-use window of the PAR `request_uri` a FAPI begin pushed,
    /// stored as a JSON object `{"expires_at": "RFC3339", "state": "..."}`:
    /// the provider's ceremony timeout, at most 600 s, and the `state` of the
    /// ceremony the request was pushed for. A FAPI begin checks it and
    /// reserves it in one write before its push, and releases the
    /// reservation when the begin goes no further; while it is live a
    /// further FAPI begin on the session is refused, and a begin of any
    /// provider keeps it. The callback that ends the ceremony it names clears
    /// it with the rest of the ceremony state; the callback of another
    /// ceremony keeps it while it is live. It holds within the session one
    /// request carries: two requests that carry the same cookie at once each
    /// hold their own copy, and the IdP enforces the single use of each
    /// `request_uri` across requests.
    pub const PAR_INFLIGHT: &str = "axess.oauth.par_inflight";

    /// The kind of the provider the callback resolved, in the serde form of
    /// the kind (`FederatedProvider`): recorded by `finish_oauth_login`
    /// from the read that found the provider, so the rows of the ceremony
    /// that follow, the login's row and the session's assurance name it and
    /// a change of the provider's configuration after that read cannot have
    /// them name another. Cleared with the rest of the ceremony state;
    /// [`CLAIM_LOCK`] keeps it for `complete_oauth_login`.
    pub const CEREMONY_KIND: &str = "axess.oauth.ceremony_kind";
}

/// What `build_auth_url` and `build_auth_url_par` return: the URL to send the
/// user to, and the three values of the ceremony that must wait in the
/// session until the callback.
///
/// Named fields, because all three values are plain strings and a positional
/// tuple would let them be swapped without a compile error. `Debug` does not
/// print the PKCE verifier, the one value that is not in the URL.
pub struct AuthUrlResult {
    /// The authorization URL to redirect the user to.
    pub url: url::Url,
    /// The CSRF `state` in the URL; the callback must echo it.
    pub csrf_state: String,
    /// The nonce the ID token must carry.
    pub nonce: String,
    /// The PKCE verifier the token request presents.
    pub pkce_verifier: String,
}

impl std::fmt::Debug for AuthUrlResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthUrlResult")
            .field("url", &self.url)
            .field("csrf_state", &self.csrf_state)
            .field("nonce", &self.nonce)
            .field("pkce_verifier", &"[redacted]")
            .finish()
    }
}

/// Abstraction over OAuth/OIDC token operations.
///
/// Production: implemented by [`OAuthProviderConfig`](super::super::OAuthProviderConfig) (uses real HTTP).
/// Tests: `MockOAuthProvider`, behind the `testing` feature (configurable responses, no HTTP).
/// Your own: for a server without OIDC; the `oauth` example's `social_login`
/// module implements it over a `SocialProvider`.
///
/// This trait covers the HTTP-dependent parts of the OAuth flow so that
/// tests can replace them with deterministic behavior.
///
/// # Timeouts
///
/// The built-in [`OAuthProviderConfig`](super::super::OAuthProviderConfig) applies a 30-second HTTP timeout
/// to all network operations (discovery, token exchange, JWKS fetch) and
/// a configurable ceremony timeout (default 10 minutes) for the full
/// authorization code flow. Custom implementations should enforce similar
/// timeouts to prevent a misbehaving IdP from blocking indefinitely.
pub trait OAuthProvider: Send + Sync + 'static {
    /// Provider name (e.g. `"google"`, `"github"`).
    fn name(&self) -> &Arc<str>;

    /// OIDC issuer URL for this provider (e.g. `"https://accounts.google.com"`).
    ///
    /// A provider that signs users in must name one. The begin keeps it in the
    /// session and the callback is compared with it, against a mix-up of two
    /// providers. A service is not built with a provider that answers `None`
    /// (the default), and a login of one that a reload or a tenant's
    /// configuration brought in is refused at the callback with
    /// [`OAuthError::NoFlow`]. An OAuth 2.0
    /// server without OIDC is named by its RFC 8414 issuer or its origin.
    fn issuer(&self) -> Option<&str> {
        None
    }

    /// OAuth client ID registered with this provider.
    fn client_id(&self) -> Option<&str> {
        None
    }

    /// Whether the IdP advertises `authorization_response_iss_parameter_supported`
    /// (RFC 9207): its authorization responses carry an `iss` parameter, and
    /// a callback without one must be refused. Defaults to `false`.
    fn authorization_response_iss_required(&self) -> bool {
        false
    }

    /// Scopes to request in the authorization URL.
    fn scopes(&self) -> &[String];

    /// Ceremony timeout for the OAuth redirect flow.
    fn ceremony_timeout(&self) -> std::time::Duration;

    /// Exchange a refresh token at the IdP's token endpoint, refusing a
    /// response whose subject is not `expected_subject`.
    ///
    /// OIDC Core 12.2 requires the ID token of a refresh response to carry the
    /// same `sub` as the original one: a token for another subject must never
    /// be taken as a refresh of this session's identity. Callers pass the
    /// subject the login recorded (`OAuthClaims::subject`). A response with no
    /// ID token has no subject to compare and passes. Providers need not
    /// override this; it checks whatever
    /// [`refresh_token_unchecked`](Self::refresh_token_unchecked) returns.
    ///
    /// Returns a [`RefreshOutcome`]: the rotated tokens always, and the
    /// verified ID-token claims when the response carried an ID token (OIDC
    /// Core 12.2 makes it optional). `original_nonce` is the `nonce` of the
    /// login that produced the refresh token; a refresh ID token that
    /// carries a nonce must equal it, one without a nonce is accepted, and
    /// a nonce with no original to compare it to is refused. The original
    /// nonce is [`OAuthClaims::nonce`], which the login returned and the
    /// caller stored beside the refresh token.
    ///
    /// `dpop` is the key the tokens are bound to, for a provider that binds
    /// them ([`binds_to_dpop`](Self::binds_to_dpop)): the token request
    /// carries a proof signed by it and the response must say `token_type`
    /// `DPoP`. A binding provider refuses `None` with
    /// [`OAuthError::DpopKeyRequired`] before anything is sent, since the
    /// refresh token sent bare would defeat the binding; a provider that
    /// cannot sign a proof refuses `Some` rather than drop it.
    fn refresh_token<'a>(
        &'a self,
        refresh_token: &'a str,
        expected_subject: &'a str,
        original_nonce: Option<&'a str>,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<RefreshOutcome, OAuthError>> + Send + 'a>> {
        Box::pin(async move {
            let outcome = self
                .refresh_token_unchecked(refresh_token, original_nonce, dpop)
                .await?;
            refresh_subject_check(outcome, expected_subject)
        })
    }

    /// [`refresh_token`](Self::refresh_token) **without** the subject check.
    ///
    /// Nothing here compares the refresh response's `sub` with the session's
    /// (OIDC Core 12.2): a response for another subject is returned as if it
    /// were a refresh of this one. This is the method providers implement;
    /// call it only where the subject is checked by other means, and use
    /// [`refresh_token`](Self::refresh_token) or
    /// `ScopedOAuth::refresh_oauth_token` everywhere else.
    fn refresh_token_unchecked<'a>(
        &'a self,
        refresh_token: &'a str,
        original_nonce: Option<&'a str>,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<RefreshOutcome, OAuthError>> + Send + 'a>>;

    /// Exchange an authorization code for claims.
    ///
    /// `dpop` is the login's key for a provider that binds tokens to one:
    /// the token request carries a proof signed by it, the response must
    /// say `token_type` `DPoP`, and the returned claims hold the key. As at
    /// [`refresh_token`](Self::refresh_token), a binding provider refuses
    /// `None` and one that cannot sign a proof refuses `Some`.
    fn exchange_code<'a>(
        &'a self,
        code: &'a str,
        pkce_verifier: String,
        nonce: String,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthClaims, OAuthError>> + Send + 'a>>;

    /// Fetch additional user claims from the OIDC UserInfo endpoint, refusing
    /// a response whose `sub` is not `expected_subject` (OIDC Core 5.3.2).
    ///
    /// A UserInfo response is only about the user the ID token named when its
    /// `sub` equals that token's `sub`. A substituted access token or a
    /// mis-routed proxy returns another user's profile otherwise, which the
    /// caller would merge or link on. The error carries neither subject.
    ///
    /// With `dpop` the request is sent with the `DPoP` authorization scheme
    /// and a proof signed by the key that carries the token's hash, and a
    /// `401` that challenges with `WWW-Authenticate: DPoP
    /// error="use_dpop_nonce"` (RFC 9449 section 9) is answered once with a
    /// proof that echoes the server's `DPoP-Nonce`. A provider that binds
    /// tokens to a DPoP key refuses `None` before anything is sent, since
    /// its access tokens are bound and one presented as `Bearer` is not the
    /// token the resource server expects.
    fn fetch_userinfo<'a>(
        &'a self,
        access_token: &'a str,
        expected_subject: &'a str,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<UserInfoClaims, OAuthError>> + Send + 'a>> {
        Box::pin(async move {
            let claims = self.fetch_userinfo_unchecked(access_token, dpop).await?;
            if claims.sub != expected_subject {
                return Err(OAuthError::SubjectMismatch);
            }
            Ok(claims)
        })
    }

    /// [`fetch_userinfo`](Self::fetch_userinfo) **without** the `sub` check.
    ///
    /// The response is returned whoever it describes (OIDC Core 5.3.2 asks
    /// the client to compare it with the ID token's `sub`): a substituted
    /// access token or a mis-routed proxy yields another user's profile, which
    /// a caller that merges or links on it would take as this user's. This is
    /// the method providers implement; call it only where the subject is
    /// checked by other means, and use [`fetch_userinfo`](Self::fetch_userinfo)
    /// or `ScopedOAuth::fetch_userinfo` everywhere else.
    fn fetch_userinfo_unchecked<'a>(
        &'a self,
        access_token: &'a str,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<UserInfoClaims, OAuthError>> + Send + 'a>>;

    /// Whether this provider requires JWT Secured Authorization Response Mode
    /// (JARM): its authorization requests ask for `response_mode=jwt`, the
    /// callback is finished from the response JWT, and a plain callback is
    /// refused. Defaults to `false`.
    fn authorization_response_jwt_required(&self) -> bool {
        false
    }

    /// Verify a JARM authorization response and return its members.
    ///
    /// The implementation checks the JWT's signature against the provider's
    /// key set (never `none`, never a symmetric algorithm), that `iss` is the
    /// provider's issuer, that `aud` names the client, and that it has not
    /// expired. Like [`verify_logout_jwt`](Self::verify_logout_jwt) it
    /// answers [`OAuthError::UnknownKid`] or [`OAuthError::JwksExpired`] when
    /// a key set refresh may help, and the caller refreshes and retries once.
    ///
    /// The default refuses: a provider that does not override it takes no
    /// signed responses.
    fn verify_authorization_response_jwt(
        &self,
        response: &str,
    ) -> Result<JarmResponse, OAuthError> {
        Err(OAuthError::Config(format!(
            "verify_authorization_response_jwt not implemented for this provider \
             (rejected response of {} bytes)",
            response.len()
        )))
    }

    /// Build an authorization URL for the OAuth flow.
    ///
    /// The PKCE verifier, the CSRF state and the nonce are drawn from `rng`,
    /// so a seeded generator reproduces them exactly.
    ///
    /// Returns the URL with the state, nonce and PKCE verifier of the ceremony
    /// ([`AuthUrlResult`]).
    fn build_auth_url(
        &self,
        options: &OAuthLoginOptions,
        rng: &dyn axess_rng::SecureRng,
    ) -> Result<AuthUrlResult, OAuthError> {
        let _ = rng;
        // Default rejects without inspecting the options; adopters override
        // to actually construct the URL. Include a hint about what was
        // rejected so the error log carries a forensics breadcrumb.
        Err(OAuthError::Config(format!(
            "build_auth_url not supported by this provider \
             (rejected request with {} extra scope hint(s))",
            options.extra_scopes.len()
        )))
    }

    /// Request a device code from the IdP's device authorization endpoint, for
    /// a device a person cannot sign in on. Show them the
    /// [`user_code`](DeviceAuthResponse::user_code) and the
    /// [`verification_uri`](DeviceAuthResponse::verification_uri), and poll
    /// with [`poll_device_token`](Self::poll_device_token), whose example runs
    /// the whole grant.
    fn request_device_code<'a>(
        &'a self,
        scopes: &'a [&'a str],
    ) -> Pin<Box<dyn Future<Output = Result<DeviceAuthResponse, OAuthError>> + Send + 'a>> {
        let scope_count = scopes.len();
        Box::pin(async move {
            Err(OAuthError::DeviceAuthorization(format!(
                "device code flow not supported by this provider \
                 (rejected {scope_count}-scope request)"
            )))
        })
    }

    /// Poll the token endpoint for a device code authorization result.
    ///
    /// `current_interval` is the polling interval the caller is currently
    /// using (in seconds, from the original [`DeviceAuthResponse::interval`]
    /// or the last [`DeviceTokenOutcome::SlowDown::new_interval`]). The
    /// implementation uses it to compute the new back-off interval to
    /// return on `slow_down` per RFC 8628 §3.5.
    ///
    /// `nonce` is `None` for a grant begun by
    /// [`request_device_code`](Self::request_device_code): the request of RFC
    /// 8628 has no nonce, so the ID token carries none, and one that does is
    /// refused. Name one only when a request of your own sent it to the IdP:
    /// the ID token must then carry the same `nonce` claim, or verification
    /// fails.
    ///
    /// `dpop` is the key the tokens will be bound to, for a provider that
    /// binds them: the token request carries a proof signed by it, the
    /// response must say `token_type` `DPoP`, and the returned claims hold
    /// the key. A binding provider refuses `None` before anything is sent.
    ///
    /// The grant ends at verified claims, not at a session:
    /// `AuthnService::complete_oauth_login` takes only the claims of a login
    /// that `finish_oauth_login` finished in the same session, and refuses
    /// these.
    ///
    /// ```
    /// use axess_factors::oauth::{DeviceTokenOutcome, OAuthProvider};
    /// use std::time::Duration;
    /// # use axess_factors::egress::EgressPolicy;
    /// # use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
    /// # use serde_json::json;
    /// # use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
    /// # let idp = MockServer::start().await;
    /// # let (key, jwk, kid) = oauth_generate_rsa_keypair();
    /// # oauth_mount_oidc_endpoints(&idp, &jwk).await;
    /// # let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    /// # header.kid = Some(kid);
    /// # let claims = json!({ "iss": idp.uri(), "aud": "tv-app", "sub": "alice", "iat": 1, "exp": 4102444800u64 });
    /// # let key = jsonwebtoken::EncodingKey::from_rsa_der(&key);
    /// # let id_token = axess_factors::jwt::encode(&header, &claims, &key)?;
    /// # let codes = json!({ "device_code": "dc-1", "user_code": "WDJB-MJHT", "expires_in": 600,
    /// #     "verification_uri": "https://idp.example.com/device", "interval": 0 });
    /// # let granted = json!({ "access_token": "at-1", "token_type": "Bearer", "id_token": id_token });
    /// # let answer = |status, body| ResponseTemplate::new(status).set_body_json(body);
    /// # Mock::given(path("/device")).respond_with(answer(200, codes)).mount(&idp).await;
    /// # let pending = answer(400, json!({ "error": "authorization_pending" }));
    /// # Mock::given(path("/token")).respond_with(pending).up_to_n_times(1).mount(&idp).await;
    /// # Mock::given(path("/token")).respond_with(answer(200, granted)).mount(&idp).await;
    /// # let provider = axess_factors::oauth::OAuthProviderConfig::discover_screened(
    /// #     "sso", &idp.uri(), "tv-app", "secret", "https://app.example.com/callback",
    /// #     EgressPolicy::screened_allowing_loopback_http(),
    /// # ).await?.with_device_authorization_endpoint(format!("{}/device", idp.uri())).build()?;
    ///
    /// // The IdP's metadata names its device authorization endpoint; for one
    /// // that does not, set it: `with_device_authorization_endpoint`.
    /// let device = provider.request_device_code(&["openid", "email"]).await?;
    /// println!("Open {} and enter {}", device.verification_uri, device.user_code);
    ///
    /// let mut interval = device.interval;
    /// let claims = loop {
    ///     tokio::time::sleep(Duration::from_secs(interval)).await;
    ///     match provider.poll_device_token(&device.device_code, interval, None, None).await? {
    ///         DeviceTokenOutcome::Authorized(claims) => break claims,
    ///         DeviceTokenOutcome::Pending => {}
    ///         DeviceTokenOutcome::SlowDown { new_interval } => interval = new_interval,
    ///         // Refused, or the device code expired: begin again.
    ///         DeviceTokenOutcome::Denied(reason) => return Err(reason.into()),
    ///     }
    /// };
    /// assert_eq!(claims.subject, "alice");
    /// # Ok(())
    /// # }
    /// ```
    fn poll_device_token<'a>(
        &'a self,
        device_code: &'a str,
        current_interval: u64,
        nonce: Option<&'a str>,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<DeviceTokenOutcome, OAuthError>> + Send + 'a>> {
        let device_code_len = device_code.len();
        let has_nonce = nonce.is_some();
        let has_key = dpop.is_some();
        Box::pin(async move {
            Err(OAuthError::DeviceAuthorization(format!(
                "device code flow not supported by this provider \
                 (rejected {device_code_len}-byte device_code, \
                 interval={current_interval}s, has_nonce={has_nonce}, has_key={has_key})"
            )))
        })
    }

    /// Verify the signature of a back-channel logout JWT using this provider's
    /// JWKS keys.
    ///
    /// Implementations MUST verify the signature against trusted keys before
    /// returning the decoded payload. The default returns an error so that any
    /// provider that forgets to override this fails closed rather than
    /// accepting unsigned logout tokens.
    fn verify_logout_jwt(&self, token: &str) -> Result<serde_json::Value, OAuthError> {
        // Default refuses to verify; adopters override. Surface the token
        // length so the param is observed and the error log carries a hint
        // about what was rejected.
        Err(OAuthError::Config(format!(
            "verify_logout_jwt not implemented for this provider \
             (rejected token of {} bytes); override to verify the logout \
             token signature before use",
            token.len()
        )))
    }

    /// Re-fetch the JWKS from the IdP's `jwks_uri`.
    fn refresh_jwks<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), OAuthError>> + Send + 'a>> {
        Box::pin(async move { Ok(()) })
    }

    /// Build the RP-Initiated Logout URL (OIDC RP-Initiated Logout 1.0).
    ///
    /// Redirects the user to the IdP's `end_session_endpoint` to terminate the
    /// IdP session. The `id_token_hint` allows the IdP to identify the session
    /// without re-authentication. The `post_logout_redirect_uri` is where the
    /// IdP redirects after logout completes.
    ///
    /// Returns `None` if the provider's metadata does not include an
    /// `end_session_endpoint`.
    fn build_end_session_url(
        &self,
        id_token_hint: Option<&str>,
        post_logout_redirect_uri: Option<&str>,
        state: Option<&str>,
    ) -> Option<url::Url> {
        let _ = (id_token_hint, post_logout_redirect_uri, state);
        None
    }

    /// Revoke an access or refresh token at the IdP (RFC 7009).
    ///
    /// Sends a POST to the IdP's `revocation_endpoint` with the token and an
    /// optional `token_type_hint` (`"access_token"` or `"refresh_token"`).
    ///
    /// Per RFC 7009, the server MUST respond with 200 even if the token is
    /// already invalid. This method returns `Ok(())` on any 2xx response.
    ///
    /// A revocation issues no token, so a provider that binds tokens to a
    /// DPoP key sends it with `dpop` `None` too; a caller that still holds
    /// the key the token is bound to passes it, and the request carries a
    /// proof signed by it, for an authorization server that wants one.
    fn revoke_token<'a>(
        &'a self,
        token: &'a str,
        token_type_hint: Option<&'a str>,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<(), OAuthError>> + Send + 'a>> {
        let _ = (token, token_type_hint, dpop);
        Box::pin(async move {
            Err(OAuthError::Config(
                "token revocation not supported by this provider".to_string(),
            ))
        })
    }

    /// Build an authorization URL using Pushed Authorization Requests (RFC 9126).
    ///
    /// Like `build_auth_url`, but sends the authorization parameters to the
    /// PAR endpoint server-to-server first, then returns a minimal redirect URL
    /// containing only `client_id` and the opaque `request_uri`. The PKCE
    /// verifier, the CSRF state and the nonce are drawn from `rng`.
    ///
    /// With `dpop`, the key the token request will present, the pushed
    /// request carries `dpop_jkt`, the key's thumbprint (RFC 9449 section
    /// 10), and the push carries a proof signed by the key (section 10.1),
    /// so the authorization server binds the code to the key before the
    /// token request presents it. Without it no `dpop_jkt` is pushed, which
    /// RFC 9449 leaves optional: the code is bound at the token request.
    ///
    /// Returns the URL with the state, nonce and PKCE verifier of the ceremony
    /// ([`AuthUrlResult`]).
    fn build_auth_url_par<'a>(
        &'a self,
        options: &'a OAuthLoginOptions,
        rng: &'a dyn axess_rng::SecureRng,
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<AuthUrlResult, OAuthError>> + Send + 'a>> {
        let _ = (options, rng, dpop);
        Box::pin(async move {
            Err(OAuthError::Config(
                "PAR not supported by this provider".to_string(),
            ))
        })
    }

    /// Push authorization parameters to the IdP's PAR endpoint (RFC 9126).
    ///
    /// Returns a `request_uri` that replaces query params in the authorization
    /// URL. The IdP stores the parameters server-side, preventing tampering
    /// and URL length issues.
    ///
    /// With `dpop` the push carries a proof signed by the key (RFC 9449
    /// section 10.1), and a `use_dpop_nonce` refusal is answered once with
    /// the server's nonce. A `dpop_jkt` parameter is the caller's to put in
    /// `params`.
    fn push_authorization_request<'a>(
        &'a self,
        params: &'a [(&'a str, &'a str)],
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<ParResponse, OAuthError>> + Send + 'a>> {
        let _ = (params, dpop);
        Box::pin(async move {
            Err(OAuthError::Config(
                "PAR not supported by this provider".to_string(),
            ))
        })
    }

    /// Generate a DPoP proof JWT (RFC 9449) for the given HTTP method and URL.
    ///
    /// The proof is signed with `key`. RFC 9449 requires every proof
    /// presented with a bound token to use the key the token is bound to
    /// (`cnf.jkt`), so the key is the caller's: make one per session with
    /// [`DpopKey::generate_for`] and the provider's
    /// [`dpop_algorithm`](Self::dpop_algorithm), and keep it for the token's
    /// life. Include the returned JWT in the `DPoP` header of the HTTP
    /// request.
    ///
    /// `jti_bytes` are the 16 random bytes behind the proof's `jti`
    /// (rendered as a version-4 UUID), and `iat` is the Unix second the
    /// proof claims to be issued at. Production callers fill the bytes
    /// from the application's [`SecureRng`](axess_rng::SecureRng) and take
    /// `iat` from its [`Clock`](axess_clock::Clock); an implementation
    /// reads neither a random source nor a clock of its own, so the same
    /// arguments give the same proof.
    ///
    /// # Errors
    ///
    /// The built provider refuses a key its profile does not permit with
    /// [`OAuthError::DpopKeyAlgorithm`]: under the FAPI profile with DPoP,
    /// a key not on P-256.
    fn generate_dpop_proof(
        &self,
        key: &DpopKey,
        http_method: &str,
        http_url: &str,
        access_token: Option<&str>,
        iat: i64,
        jti_bytes: [u8; 16],
    ) -> Result<DpopProof, OAuthError> {
        let _ = (key, http_method, http_url, access_token, iat, jti_bytes);
        Err(OAuthError::Config(
            "DPoP not supported by this provider".to_string(),
        ))
    }

    /// Return the FAPI configuration, if this provider has FAPI enabled.
    fn fapi_config(&self) -> Option<&FapiConfig> {
        None
    }

    /// Whether this provider binds its tokens to a DPoP key (RFC 9449).
    ///
    /// When it does, the service makes a key at `begin_oauth_login`, passes
    /// it to the code exchange and the pushed authorization request, and
    /// returns it in
    /// [`OAuthClaims::dpop_key`](crate::oauth::OAuthClaims::dpop_key) for the
    /// caller to keep and hand back on every later call with the tokens.
    ///
    /// Required, with no default: a provider whose
    /// [`fapi_config`](Self::fapi_config) names
    /// [`SenderConstraint::DPoP`](crate::oauth::SenderConstraint::DPoP)
    /// binds only if its token requests sign the proofs they are given, which
    /// only the implementation knows. Answer `true` exactly when the
    /// implementation honours the key it is passed.
    /// [`OAuthProviderConfig`](crate::oauth::OAuthProviderConfig) answers
    /// from the switch its builder resolved: on when the IdP advertises DPoP,
    /// unless [`without_dpop`](crate::oauth::OAuthProviderBuilder::without_dpop)
    /// was called, and on under the FAPI profile with
    /// [`SenderConstraint::binds_dpop`](crate::oauth::SenderConstraint::binds_dpop).
    fn binds_to_dpop(&self) -> bool;

    /// The algorithm this provider's DPoP proofs are signed with, and so the
    /// curve of the key a login makes for it (`begin_oauth_login`) and of
    /// the one `ScopedOAuth::new_dpop_key` draws: `ES256` unless the
    /// implementation says otherwise. A proof itself is always signed with
    /// the algorithm of the key it is given, so this is read only where a
    /// key is made.
    fn dpop_algorithm(&self) -> DpopAlgorithm {
        DpopAlgorithm::Es256
    }

    /// Exchange client credentials for an access token (OAuth 2.0 Client
    /// Credentials grant, RFC 6749 section 4.4).
    ///
    /// `dpop` is the key the token will be bound to, for a provider that
    /// binds tokens: the token request carries a proof signed by it and the
    /// response must say `token_type` `DPoP`; the caller keeps the key
    /// beside the token and signs every use of it. A binding provider
    /// refuses `None` before anything is sent, since the answer would be a
    /// bearer token where a bound one was asked for.
    ///
    /// ```
    /// use axess_factors::oauth::OAuthProvider;
    /// # use axess_factors::{egress::EgressPolicy, oauth::OAuthProviderConfig};
    /// # use axess_testing::oauth_wiremock::oauth_mount_oidc_endpoints;
    /// # use serde_json::json;
    /// # use wiremock::{Mock, MockServer, ResponseTemplate, matchers::{body_string_contains, path}};
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
    /// # let idp = MockServer::start().await;
    /// # oauth_mount_oidc_endpoints(&idp, &axess_testing::oauth_wiremock::oauth_generate_rsa_keypair().1).await;
    /// # let granted = json!({ "access_token": "at-1", "token_type": "Bearer",
    /// #     "expires_in": 300, "scope": "invoices:read" });
    /// # Mock::given(path("/token")).and(body_string_contains("grant_type=client_credentials"))
    /// #     .respond_with(ResponseTemplate::new(200).set_body_json(granted)).mount(&idp).await;
    /// # let provider = OAuthProviderConfig::discover_screened(
    /// #     "sso", &idp.uri(), "billing-job", "secret", "https://app.example.com/callback",
    /// #     EgressPolicy::screened_allowing_loopback_http(),
    /// # ).await?.build()?;
    ///
    /// // This provider binds no tokens to a DPoP key, so it takes none.
    /// let token = provider.client_credentials(&["invoices:read"], None).await?;
    /// let authorization = format!("{} {}", token.token_type, &*token.access_token);
    /// assert_eq!(authorization, "Bearer at-1");
    ///
    /// // The IdP may grant fewer scopes than were asked for.
    /// assert_eq!(token.scope.as_deref(), Some("invoices:read"));
    /// # Ok(())
    /// # }
    /// ```
    fn client_credentials<'a>(
        &'a self,
        scopes: &'a [&'a str],
        dpop: Option<DpopSigner<'a>>,
    ) -> Pin<Box<dyn Future<Output = Result<ClientCredentialsToken, OAuthError>> + Send + 'a>> {
        let _ = (scopes, dpop);
        Box::pin(async move {
            Err(OAuthError::Config(
                "client_credentials not supported by this provider".to_string(),
            ))
        })
    }
}

#[cfg(test)]
mod provider_default_methods_tests {
    use super::*;

    /// Minimal stub to exercise the trait's default method bodies.
    /// Only the required methods are real; everything else falls
    /// through to the trait default, which is exactly what
    /// is pinning.
    struct StubProvider {
        name: Arc<str>,
        scopes: Vec<String>,
    }

    impl OAuthProvider for StubProvider {
        fn name(&self) -> &Arc<str> {
            &self.name
        }
        fn scopes(&self) -> &[String] {
            &self.scopes
        }
        fn ceremony_timeout(&self) -> std::time::Duration {
            std::time::Duration::from_secs(600)
        }
        fn binds_to_dpop(&self) -> bool {
            false
        }
        fn refresh_token_unchecked<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
            _: Option<DpopSigner<'a>>,
        ) -> Pin<Box<dyn Future<Output = Result<RefreshOutcome, OAuthError>> + Send + 'a>> {
            Box::pin(async move { Err(OAuthError::Config("stub".into())) })
        }
        fn exchange_code<'a>(
            &'a self,
            _: &'a str,
            _: String,
            _: String,
            _: Option<DpopSigner<'a>>,
        ) -> Pin<Box<dyn Future<Output = Result<OAuthClaims, OAuthError>> + Send + 'a>> {
            Box::pin(async move { Err(OAuthError::Config("stub".into())) })
        }
        fn fetch_userinfo_unchecked<'a>(
            &'a self,
            _: &'a str,
            _: Option<DpopSigner<'a>>,
        ) -> Pin<Box<dyn Future<Output = Result<UserInfoClaims, OAuthError>> + Send + 'a>> {
            Box::pin(async move { Err(OAuthError::Config("stub".into())) })
        }
    }

    fn stub() -> StubProvider {
        StubProvider {
            name: Arc::from("stub"),
            scopes: vec![],
        }
    }

    /// A provider that does not override `issuer()` must
    /// return `None`. The default exists to guard against silently
    /// returning a fabricated string ("xyzzy" from a mutation) which
    /// would let downstream code accept a token without checking the
    /// real `iss` claim.
    #[test]
    fn default_issuer_returns_none() {
        assert!(stub().issuer().is_none());
    }

    /// A provider that does not override `client_id()` must
    /// return `None`. A bogus default would leak into PAR / token
    /// exchange paths.
    #[test]
    fn default_client_id_returns_none() {
        assert!(stub().client_id().is_none());
    }

    /// A provider that says nothing of the authorization response requires
    /// neither its `iss` nor a signed one.
    #[test]
    fn default_authorization_response_requirements_are_none() {
        assert!(!stub().authorization_response_iss_required());
        assert!(!stub().authorization_response_jwt_required());
    }

    /// The default `verify_logout_jwt` MUST fail closed.
    /// The trait doc explicitly contracts this so a forgotten override
    /// rejects unsigned logout tokens. A mutation to `Ok(Default::default())`
    /// would silently accept any payload.
    #[test]
    fn default_verify_logout_jwt_fails_closed() {
        let result = stub().verify_logout_jwt("any.jwt.payload");
        assert!(result.is_err(), "default must reject unsigned tokens");
        match result.unwrap_err() {
            OAuthError::Config(msg) => assert!(msg.contains("verify_logout_jwt")),
            other => panic!("expected Config error, got {other:?}"),
        }
    }

    /// A provider that describes a FAPI profile with DPoP but does not sign
    /// proofs. A login through it runs the way the service runs one: a key
    /// when the provider says it binds, the exchange given that key.
    struct DescribesDpop(StubProvider, FapiConfig);

    impl OAuthProvider for DescribesDpop {
        fn name(&self) -> &Arc<str> {
            self.0.name()
        }
        fn scopes(&self) -> &[String] {
            self.0.scopes()
        }
        fn ceremony_timeout(&self) -> std::time::Duration {
            self.0.ceremony_timeout()
        }
        fn fapi_config(&self) -> Option<&FapiConfig> {
            Some(&self.1)
        }
        fn binds_to_dpop(&self) -> bool {
            false
        }
        fn refresh_token_unchecked<'a>(
            &'a self,
            refresh_token: &'a str,
            original_nonce: Option<&'a str>,
            dpop: Option<DpopSigner<'a>>,
        ) -> Pin<Box<dyn Future<Output = Result<RefreshOutcome, OAuthError>> + Send + 'a>> {
            self.0
                .refresh_token_unchecked(refresh_token, original_nonce, dpop)
        }
        fn exchange_code<'a>(
            &'a self,
            _: &'a str,
            _: String,
            _: String,
            _: Option<DpopSigner<'a>>,
        ) -> Pin<Box<dyn Future<Output = Result<OAuthClaims, OAuthError>> + Send + 'a>> {
            Box::pin(async { Err(OAuthError::TokenExchange("reached the exchange".into())) })
        }
        fn fetch_userinfo_unchecked<'a>(
            &'a self,
            access_token: &'a str,
            dpop: Option<DpopSigner<'a>>,
        ) -> Pin<Box<dyn Future<Output = Result<UserInfoClaims, OAuthError>> + Send + 'a>> {
            self.0.fetch_userinfo_unchecked(access_token, dpop)
        }
    }

    /// The profile's description alone does not make the service mint a key
    /// the provider would then refuse: whether it binds is the provider's
    /// own answer, so the login reaches its exchange.
    #[tokio::test]
    async fn a_provider_that_describes_a_dpop_profile_reaches_its_exchange() {
        let provider = DescribesDpop(stub(), FapiConfig::default());
        assert!(
            provider
                .fapi_config()
                .is_some_and(|f| f.sender_constraint.binds_dpop()),
            "the case: a DPoP profile"
        );
        let rng = axess_rng::testing::MockRng::new(7);
        let key = provider.binds_to_dpop().then(|| DpopKey::generate(&rng));
        let signer = key.as_ref().map(|key| DpopSigner { key, rng: &rng });
        let outcome = provider
            .exchange_code("code", "v".into(), "n".into(), signer)
            .await;
        assert!(
            matches!(&outcome, Err(OAuthError::TokenExchange(m)) if m == "reached the exchange"),
            "{outcome:?}"
        );
    }

    /// A provider without FAPI configured must return `None`.
    /// A leaked default `FapiConfig` would silently turn on
    /// sender-constraint enforcement for non-FAPI providers.
    #[test]
    fn default_fapi_config_returns_none() {
        assert!(stub().fapi_config().is_none());
    }
}
