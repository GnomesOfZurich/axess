//! RFC 8693 OAuth 2.0 Token Exchange (`delegated-exchange` feature).
//! On-demand on-behalf-of: take a
//! subject token proving the user's identity (typically the user's
//! current axess session JWT or an inbound JWT-SVID) and exchange it at
//! a configured token endpoint for a fresh token scoped to a downstream
//! service. No persistent storage; the input is the user's
//! authorization. See [`docs/identity/delegated-obo.md`](../../../../docs/identity/delegated-obo.md)
//! for the use-case taxonomy and the comparison with
#![cfg_attr(
    feature = "delegated-stored",
    doc = "[the stored module](crate::delegated::stored)."
)]
#![cfg_attr(not(feature = "delegated-stored"), doc = "the stored module.")]

use std::sync::Arc;

use reqwest::header::AUTHORIZATION;
use serde::Deserialize;
use url::Url;

use crate::delegated::body::{read_error_body, read_success_body};
use crate::delegated::error::DelegatedError;
use axess_factors::ZeroizedString;
use axess_factors::egress::TrustAnchors;

/// Standard RFC 8693 `token_type` URIs. Use as
/// [`TokenExchangeRequest::subject_token_type`] /
/// [`TokenExchangeRequest::actor_token_type`].
pub mod token_types {
    /// Generic access token: `urn:ietf:params:oauth:token-type:access_token`.
    pub const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";
    /// JWT: `urn:ietf:params:oauth:token-type:jwt`. Use when the
    /// subject token is a JWT (axess session, JWT-SVID, OIDC ID
    /// token).
    pub const JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
    /// SAML 2.0 assertion: `urn:ietf:params:oauth:token-type:saml2`.
    pub const SAML2: &str = "urn:ietf:params:oauth:token-type:saml2";
    /// Refresh token: `urn:ietf:params:oauth:token-type:refresh_token`.
    pub const REFRESH_TOKEN: &str = "urn:ietf:params:oauth:token-type:refresh_token";
    /// ID token: `urn:ietf:params:oauth:token-type:id_token`.
    pub const ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";
}

/// The `grant_type` value RFC 8693 §2.1 mandates.
const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// Inputs to a single token exchange. Builder-style usage:
///
/// ```
/// use axess_core::delegated::exchange::{TokenExchangeRequest, token_types};
///
/// # let (user_session_jwt, workload_jwt) = ("user-jwt", "workload-jwt");
/// let request = TokenExchangeRequest::new(user_session_jwt, token_types::JWT)
///     .with_audience("https://compute-worker.example.org")
///     .with_scopes(["compute.read", "compute.write"])
///     .with_actor_token(workload_jwt, token_types::JWT);
/// assert_eq!(request.scopes, ["compute.read", "compute.write"]);
/// // Neither token is printed.
/// let printed = format!("{request:?}");
/// assert!(!printed.contains("user-jwt") && !printed.contains("workload-jwt"));
/// ```
///
/// [`TokenExchangeClient::exchange`] sends it.
#[derive(Clone)]
pub struct TokenExchangeRequest {
    /// The user's current token; proves who the exchange is "on
    /// behalf of". Required. Held as a [`ZeroizedString`], so its bytes
    /// are zeroed when the request drops.
    pub subject_token: ZeroizedString,
    /// `urn:ietf:params:oauth:token-type:*` describing
    /// `subject_token`. See [`token_types`] for the standard values.
    pub subject_token_type: String,
    /// Optional `actor_token`; proves who is *acting on the user's
    /// behalf*: the delegation of RFC 8693 section 1.1, which preserves the
    /// actor chain across hops. Typically the application's own
    /// workload-identity JWT. Held as a [`ZeroizedString`], as
    /// `subject_token` is.
    pub actor_token: Option<ZeroizedString>,
    /// Token-type URI for `actor_token`.
    pub actor_token_type: Option<String>,
    /// `audience`: the downstream service's logical identifier.
    /// The AS encodes this into the issued token's `aud` claim so
    /// downstream verifiers can pin it.
    pub audience: Option<String>,
    /// `resource`: alternative to `audience` per RFC 8707; a URI
    /// identifying the target resource. Some AS implementations
    /// require this instead of `audience`.
    pub resource: Option<Url>,
    /// OAuth scopes requested for the exchanged token.
    pub scopes: Vec<String>,
    /// `requested_token_type`: what the AS should return. Defaults
    /// to access_token; some AS use this to issue ID tokens or
    /// refresh tokens via exchange.
    pub requested_token_type: Option<String>,
}

/// Prints the token types and the exchange parameters but not the tokens:
/// `{:?}` of a request ends up in logs and panic messages, and both tokens
/// are bearer credentials.
impl std::fmt::Debug for TokenExchangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenExchangeRequest")
            .field("subject_token", &"[redacted]")
            .field("subject_token_type", &self.subject_token_type)
            .field(
                "actor_token",
                &self.actor_token.as_ref().map(|_| "[redacted]"),
            )
            .field("actor_token_type", &self.actor_token_type)
            .field("audience", &self.audience)
            .field("resource", &self.resource)
            .field("scopes", &self.scopes)
            .field("requested_token_type", &self.requested_token_type)
            .finish()
    }
}

impl TokenExchangeRequest {
    /// Build a request with the subject token + type. All other
    /// fields default to `None` / empty. The token is taken as a
    /// [`ZeroizedString`]: a `String` moves in without a copy, and a `&str`
    /// is copied once into it.
    pub fn new(
        subject_token: impl Into<ZeroizedString>,
        subject_token_type: impl Into<String>,
    ) -> Self {
        Self {
            subject_token: subject_token.into(),
            subject_token_type: subject_token_type.into(),
            actor_token: None,
            actor_token_type: None,
            audience: None,
            resource: None,
            scopes: Vec::new(),
            requested_token_type: None,
        }
    }

    /// Attach an actor token + type, for RFC 8693 actor-chain
    /// preservation. The token is taken as a [`ZeroizedString`], as in
    /// [`new`](Self::new).
    pub fn with_actor_token(
        mut self,
        actor_token: impl Into<ZeroizedString>,
        actor_token_type: impl Into<String>,
    ) -> Self {
        self.actor_token = Some(actor_token.into());
        self.actor_token_type = Some(actor_token_type.into());
        self
    }

    /// Set the downstream audience.
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// Set the downstream resource (RFC 8707 alternative to audience).
    pub fn with_resource(mut self, resource: Url) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Set the requested scopes.
    pub fn with_scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Set `requested_token_type`. Defaults to `None` (= access_token).
    pub fn with_requested_token_type(mut self, t: impl Into<String>) -> Self {
        self.requested_token_type = Some(t.into());
        self
    }
}

/// The exchanged-token result, per RFC 8693 §2.2.
#[derive(Debug)]
pub struct TokenExchangeResponse {
    /// The issued token. Plaintext is held in a [`ZeroizedString`]
    /// so the in-memory copy zeroes on drop.
    pub access_token: ZeroizedString,
    /// `issued_token_type` per RFC 8693 §2.2.1. AS implementations
    /// must echo this; carries the same URN shape as
    /// `requested_token_type`.
    pub issued_token_type: String,
    /// `token_type` per RFC 6749 §5.1; almost always `Bearer`. Required in
    /// the response: one without it is refused as malformed.
    pub token_type: String,
    /// Seconds until the issued token expires. `None` if the AS
    /// omitted `expires_in`.
    pub expires_in: Option<u64>,
    /// Granted scopes (may be a subset of requested).
    pub scopes: Vec<String>,
    /// `refresh_token`: RFC 8693 explicitly *recommends against*
    /// returning a refresh token from a token-exchange call, but some
    /// AS do anyway. Captured if present so adopter code can route into
    /// the `stored` module if persistence is wanted.
    pub refresh_token: Option<ZeroizedString>,
}

/// Token-exchange client: one per (AS, axess-client-credentials)
/// tuple. Holds the AS's token endpoint URL + the client credentials
/// axess presents to authenticate itself to the AS.
#[derive(Debug, Clone)]
pub struct TokenExchangeClient {
    token_endpoint: Url,
    client_id: String,
    client_secret: Option<Arc<ZeroizedString>>,
    http: reqwest::Client,
    trust_anchors: TrustAnchors,
}

impl TokenExchangeClient {
    /// Build a client. The `client_secret` is optional; some AS
    /// flows authenticate axess via mTLS at the transport layer
    /// instead of a shared secret, in which case pass `None` and name the
    /// client certificate with
    /// [`with_client_settings`](Self::with_client_settings).
    ///
    /// The endpoint must be HTTPS (plain HTTP only to a loopback host); any
    /// other endpoint is refused by [`exchange`](Self::exchange) before a
    /// request is sent. The default client follows no redirects and has a
    /// connect timeout of 10 seconds and a request timeout of 30 seconds.
    ///
    /// The trust anchors are the operating system's store
    /// ([`TrustAnchors::platform`](axess_factors::egress::TrustAnchors::platform));
    /// [`new_with_trust_anchors`](Self::new_with_trust_anchors) names others.
    ///
    /// # Errors
    ///
    /// [`DelegatedError::ClientBuild`] when the default HTTP client cannot be
    /// built: the process installed no rustls crypto provider, or the
    /// operating system's trust store cannot be read or holds no certificate (a Linux host or
    /// container with no CA bundle;
    /// [`new_with_trust_anchors`](Self::new_with_trust_anchors) names other
    /// anchors). No client with the protections missing is built in its
    /// place.
    pub fn new(
        token_endpoint: Url,
        client_id: impl Into<String>,
        client_secret: Option<ZeroizedString>,
    ) -> Result<Self, DelegatedError> {
        Self::new_with_trust_anchors(
            token_endpoint,
            client_id,
            client_secret,
            TrustAnchors::platform(),
        )
    }

    /// As [`new`](Self::new), the HTTP client believing `trust_anchors` in
    /// place of the operating system's store: the bundled web roots
    /// (`bundled-roots` feature) on a host or in a container with no CA
    /// bundle, or the deployment's own set. The anchors stay when
    /// [`with_client_settings`](Self::with_client_settings) builds the client
    /// again, unless its settings name others.
    ///
    /// # Errors
    ///
    /// [`DelegatedError::ClientBuild`] when the HTTP client cannot be built:
    /// the process installed no rustls crypto provider, or `trust_anchors`
    /// are the operating system's and its store cannot be read or holds no certificate.
    pub fn new_with_trust_anchors(
        token_endpoint: Url,
        client_id: impl Into<String>,
        client_secret: Option<ZeroizedString>,
        trust_anchors: TrustAnchors,
    ) -> Result<Self, DelegatedError> {
        let http = crate::outbound_http::hardened_client(&trust_anchors, |settings| settings)?;
        Ok(Self {
            token_endpoint,
            client_id: client_id.into(),
            client_secret: client_secret.map(Arc::new),
            http,
            trust_anchors,
        })
    }

    /// Add settings to the HTTP client of the token exchange: a `User-Agent`, a
    /// trusted root certificate, a client certificate for outbound mTLS,
    /// timeouts.
    ///
    /// The client is built again with `configure`'s settings before the
    /// library's own, so it still follows no redirect: a
    /// [`ClientSettings`](axess_factors::egress::ClientSettings) offers
    /// nothing that could change that, and a whole client of the caller's
    /// own is not taken, since a redirect it followed would carry the
    /// credentials to wherever it points. A proxy named in the environment
    /// (`HTTPS_PROXY`) is followed, as before. The endpoint check (HTTPS, or
    /// HTTP to a loopback host) still applies.
    ///
    /// # Errors
    ///
    /// [`DelegatedError::ClientBuild`] when the client cannot be built with the
    /// settings.
    pub fn with_client_settings(
        mut self,
        configure: impl FnOnce(
            axess_factors::egress::ClientSettings,
        ) -> axess_factors::egress::ClientSettings,
    ) -> Result<Self, DelegatedError> {
        self.http = crate::outbound_http::hardened_client(&self.trust_anchors, configure)?;
        Ok(self)
    }

    /// Perform one token exchange. The returned `access_token` is
    /// the downstream-scoped token the caller passes to the target
    /// service.
    ///
    /// The form is built from borrows of the request, so neither token is
    /// copied into it. reqwest then encodes the form into the request body,
    /// and that body, with the buffers that send it, is not zeroed by this
    /// library.
    ///
    /// # Example
    ///
    /// ```
    /// use axess_core::delegated::exchange::{
    ///     TokenExchangeClient, TokenExchangeRequest, token_types,
    /// };
    ///
    /// # use wiremock::{Mock, ResponseTemplate, matchers::{body_string_contains, method, path}};
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # axess_core::tls::install_default_provider()?;
    /// # let server = wiremock::MockServer::start().await;
    /// # Mock::given(method("POST"))
    /// #     .and(path("/token"))
    /// #     .and(body_string_contains("subject_token=user-jwt"))
    /// #     .and(body_string_contains("audience=https%3A%2F%2Fapi.example.org"))
    /// #     .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
    /// #         "access_token": "downstream-token",
    /// #         "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    /// #         "token_type": "Bearer",
    /// #         "expires_in": 300,
    /// #         "scope": "read:data",
    /// #     })))
    /// #     .mount(&server)
    /// #     .await;
    /// # let token_endpoint = format!("{}/token", server.uri()).parse()?;
    /// # let (client_secret, user_jwt) = ("example-secret", "user-jwt");
    /// let secret = Some(client_secret.into());
    /// let client = TokenExchangeClient::new(token_endpoint, "example-api", secret)?;
    ///
    /// let request = TokenExchangeRequest::new(user_jwt, token_types::JWT)
    ///     .with_audience("https://api.example.org")
    ///     .with_scopes(["read:data", "write:data"]);
    /// let response = client.exchange(&request).await?;
    ///
    /// // What the downstream call carries as its bearer token.
    /// assert_eq!(&*response.access_token, "downstream-token");
    /// assert_eq!(response.expires_in, Some(300));
    /// // The service may grant less than was asked for.
    /// assert_eq!(response.scopes, ["read:data"]);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn exchange(
        &self,
        request: &TokenExchangeRequest,
    ) -> Result<TokenExchangeResponse, DelegatedError> {
        // Before any request: the subject token and client credentials go
        // in this POST.
        crate::outbound_http::require_https_or_loopback(&self.token_endpoint)
            .map_err(|reason| DelegatedError::Transport(reason.to_string()))?;
        let scope = request.scopes.join(" ");
        let form = exchange_form(&self.client_id, request, &scope);

        let mut req = self.http.post(self.token_endpoint.clone());
        if let Some(secret) = &self.client_secret {
            let header = axess_factors::basic_authorization(&self.client_id, secret)
                .map_err(DelegatedError::ClientCredentials)?;
            req = req.header(AUTHORIZATION, header);
        }

        // `without_url`: reqwest's message names the URL it was sent to.
        let mut response = req
            .form(&form)
            .send()
            .await
            .map_err(|e| DelegatedError::Transport(e.without_url().to_string()))?;

        let status = response.status();
        if !status.is_success() {
            let body = read_error_body(&mut response).await;
            return Err(DelegatedError::TokenEndpoint {
                status: status.as_u16(),
                body: crate::delegated::body::log_safe(&body),
            });
        }

        let body = read_success_body(&mut response).await?;
        let parsed: TokenExchangeResponseBody = serde_json::from_slice(&body).map_err(|e| {
            DelegatedError::MalformedResponse(axess_factors::http_body::log_safe_parse_error(&e))
        })?;
        if parsed.access_token.is_empty() {
            return Err(DelegatedError::MalformedResponse(
                "access_token field is empty".into(),
            ));
        }

        let scopes: Vec<String> = parsed
            .scope
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            // RFC 6749 section 5.1: an omitted `scope` is the scope requested.
            .unwrap_or_else(|| request.scopes.clone());

        Ok(TokenExchangeResponse {
            access_token: parsed.access_token,
            issued_token_type: parsed.issued_token_type,
            token_type: parsed.token_type,
            expires_in: parsed.expires_in,
            scopes,
            refresh_token: parsed.refresh_token,
        })
    }
}

/// The RFC 8693 §2.1 form of one exchange. Every value borrows: the tokens
/// and the other parameters from `request`, the client id from the client,
/// and `scope`, the requested scopes joined by spaces, from the caller. A
/// request with no scopes sends no `scope`.
fn exchange_form<'a>(
    client_id: &'a str,
    request: &'a TokenExchangeRequest,
    scope: &'a str,
) -> Vec<(&'static str, &'a str)> {
    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", GRANT_TYPE_TOKEN_EXCHANGE),
        ("subject_token", &request.subject_token),
        ("subject_token_type", &request.subject_token_type),
        ("client_id", client_id),
    ];
    if let Some(actor_token) = request.actor_token.as_deref() {
        form.push(("actor_token", actor_token));
    }
    if let Some(actor_token_type) = request.actor_token_type.as_deref() {
        form.push(("actor_token_type", actor_token_type));
    }
    if let Some(audience) = request.audience.as_deref() {
        form.push(("audience", audience));
    }
    if let Some(resource) = &request.resource {
        form.push(("resource", resource.as_str()));
    }
    if !request.scopes.is_empty() {
        form.push(("scope", scope));
    }
    if let Some(t) = request.requested_token_type.as_deref() {
        form.push(("requested_token_type", t));
    }
    form
}

/// RFC 8693 §2.2.1 token-exchange response body.
#[derive(Debug, Deserialize)]
struct TokenExchangeResponseBody {
    /// Wire field. Typed [`ZeroizedString`] so the plaintext the
    /// provider sent is redacted in `Debug` and zeroed on drop: this
    /// struct is where the token first lands, and zeroing only the
    /// copy would leave the original in the heap for the process's
    /// lifetime.
    access_token: ZeroizedString,
    /// Required (RFC 8693 section 2.2.1): an answer without it is refused.
    issued_token_type: String,
    /// Required (RFC 8693 section 2.2.1): an answer without it is refused,
    /// as the outbound OAuth client refuses one.
    token_type: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    refresh_token: Option<ZeroizedString>,
}

#[cfg(test)]
mod tests;
