//! GCP Workload Identity Federation adapter.
//!
//! Two-stage exchange of an external OIDC token for usable GCP
//! credentials:
//!
//! 1. **GCP STS token exchange**: RFC 8693 POST to
//!    `https://sts.googleapis.com/v1/token`. The external token
//!    (K8s SA, GitHub Actions OIDC, axess JWT) is the
//!    `subject_token`; the response is a short-lived **federated
//!    access token** scoped to the GCP workload identity pool
//!    provider.
//! 2. **Service-account impersonation** (optional, common):
//!    POST to
//!    `https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{email}:generateAccessToken`
//!    with the federated token as the `Authorization: Bearer` header.
//!    Returns an **SA-scoped access token** usable for the broad
//!    range of GCP APIs that won't accept a raw federated token.
//!
//! # Why two stages
//!
//! GCP's federated token alone can only call APIs that explicitly
//! accept WIF principals (a small subset). Most adopters configure
//! their workload identity pool to grant
//! `roles/iam.serviceAccountTokenCreator` on a target SA, then
//! impersonate that SA per request. Stage 2 surfaces that pattern
//! as a first-class call rather than asking adopters to roll their
//! own.
//!
//! # `audience` shape
//!
//! GCP rejects WIF token exchanges whose `audience` claim doesn't
//! match the configured pool provider. The format is fixed:
//!
//! ```text
//! //iam.googleapis.com/projects/<NUMBER>/locations/global/workloadIdentityPools/<POOL>/providers/<PROVIDER>
//! ```
//!
//! [`WorkloadIdentityPoolProvider`] composes a valid string from
//! the three components.
//!
//! # Example
//!
//! ```rust
//! use axess_core::workload::outbound::cloud_sts::gcp::{
//!     GcpError, GcpStsClient, GcpServiceAccountImpersonator,
//!     WorkloadIdentityPoolProvider,
//! };
//!
//! # use wiremock::{Mock, MockServer, ResponseTemplate, matchers::{body_string_contains, header}};
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # axess_core::tls::install_default_provider()?;
//! # let google = MockServer::start().await;
//! # let federated = r#"{"access_token":"federated-token","token_type":"Bearer","expires_in":3600}"#;
//! # let account = r#"{"accessToken":"account-token","expireTime":"2030-01-01T00:00:00Z"}"#;
//! # Mock::given(body_string_contains("subject_token=worker-token"))
//! #     .respond_with(ResponseTemplate::new(200).set_body_string(federated)).mount(&google).await;
//! # Mock::given(header("authorization", "Bearer federated-token"))
//! #     .respond_with(ResponseTemplate::new(200).set_body_string(account)).mount(&google).await;
//! # Mock::given(body_string_contains("subject_token=another-token"))
//! #     .respond_with(ResponseTemplate::new(400).set_body_string(r#"{"error":"invalid_grant"}"#))
//! #     .mount(&google).await;
//! # let oidc_token = "worker-token";
//! let audience = WorkloadIdentityPoolProvider::new(
//!     123_456_789, "axess-pool", "github-actions",
//! );
//! let sts = GcpStsClient::new()?;
//! # let sts = sts.with_endpoint(google.uri().parse()?);
//! let federated = sts
//!     .exchange_token(
//!         oidc_token,
//!         &audience,
//!         &["https://www.googleapis.com/auth/cloud-platform"],
//!     )
//!     .await?;
//!
//! let imp = GcpServiceAccountImpersonator::new()?;
//! # let imp = imp.with_endpoint_base(google.uri().parse()?);
//! let sa_token = imp
//!     .generate_access_token(
//!         &federated.access_token,
//!         "axess-worker@my-project.iam.gserviceaccount.com",
//!         &["https://www.googleapis.com/auth/bigquery"],
//!         None,
//!     )
//!     .await?;
//! # assert_eq!(&*sa_token.access_token, "account-token");
//!
//! // A token the pool's provider does not trust.
//! let refused = sts
//!     .exchange_token(
//!         "another-token",
//!         &audience,
//!         &["https://www.googleapis.com/auth/cloud-platform"],
//!     )
//!     .await;
//! assert!(matches!(refused, Err(GcpError::Sts { http_status: 400, .. })));
//! # Ok(())
//! # }
//! ```

use std::sync::Arc;
use std::time::Duration;

use axess_clock::Timestamp;
use axess_factors::egress::TrustAnchors;
use axess_factors::http_body::log_safe_snippet;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use url::Url;

/// Time allowed for one request from send to last response byte, unless
/// `with_timeout` on the client says otherwise.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

use crate::authn::factor::ZeroizedString;

const STS_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const STS_SUBJECT_TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const STS_REQUESTED_TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";

fn default_sts_endpoint() -> Url {
    Url::parse("https://sts.googleapis.com/v1/token").expect("default GCP STS endpoint is valid")
}

fn default_iam_credentials_base() -> Url {
    Url::parse("https://iamcredentials.googleapis.com/")
        .expect("default GCP IAM Credentials endpoint is valid")
}

// ── Audience helper ──────────────────────────────────────────────────────────

/// Identifies a GCP workload identity pool provider. The
/// [`as_str`](Self::as_str) form is exactly what GCP's STS expects as
/// the `audience` claim.
#[derive(Debug, Clone)]
pub struct WorkloadIdentityPoolProvider {
    audience: String,
}

impl WorkloadIdentityPoolProvider {
    /// Compose the provider URN from its three components.
    ///
    /// - `project_number`: the numeric GCP project number (not the
    ///   project id string).
    /// - `pool_id`: the workload identity pool name.
    /// - `provider_id`: the provider within the pool.
    pub fn new(
        project_number: u64,
        pool_id: impl AsRef<str>,
        provider_id: impl AsRef<str>,
    ) -> Self {
        Self {
            audience: format!(
                "//iam.googleapis.com/projects/{}/locations/global/workloadIdentityPools/{}/providers/{}",
                project_number,
                pool_id.as_ref(),
                provider_id.as_ref(),
            ),
        }
    }

    /// Construct directly from a pre-formatted audience string:
    /// escape hatch for adopters loading the value from config.
    pub fn from_audience(audience: impl Into<String>) -> Self {
        Self {
            audience: audience.into(),
        }
    }

    /// Borrow the audience URN.
    pub fn as_str(&self) -> &str {
        &self.audience
    }
}

// ── STS step (stage 1) ───────────────────────────────────────────────────────

/// Federated access token returned by [`GcpStsClient::exchange_token`].
#[derive(Debug)]
pub struct GcpFederatedToken {
    /// The federated access token. Zeroed on drop.
    pub access_token: ZeroizedString,
    /// Seconds until expiry per GCP's response.
    pub expires_in: Option<u64>,
    /// `token_type`: `Bearer` per GCP.
    pub token_type: String,
}

/// Step 1 client: exchanges an external OIDC token for a GCP
/// federated access token at the GCP STS endpoint.
#[derive(Clone)]
pub struct GcpStsClient {
    endpoint: Arc<Url>,
    http: reqwest::Client,
    trust_anchors: TrustAnchors,
    timeout: Duration,
}

impl GcpStsClient {
    /// Construct with the default GCP STS endpoint
    /// (`https://sts.googleapis.com/v1/token`). The default HTTP client
    /// follows no redirects and bounds connection setup to 10 seconds; each
    /// request carries this client's own timeout
    /// ([`with_timeout`](Self::with_timeout)), which replaces the default
    /// client's 30-second request bound.
    ///
    /// The trust anchors are the operating system's store
    /// ([`TrustAnchors::platform`](axess_factors::egress::TrustAnchors::platform));
    /// [`new_with_trust_anchors`](Self::new_with_trust_anchors) names others.
    ///
    /// # Errors
    ///
    /// [`GcpError::ClientBuild`] when the default HTTP client cannot be built: the
    /// process installed no rustls crypto provider, or the operating system's
    /// trust store cannot be read or holds no certificate (a Linux host or container with no CA
    /// bundle; [`new_with_trust_anchors`](Self::new_with_trust_anchors) names
    /// other anchors). No client with the protections missing is built in its
    /// place.
    pub fn new() -> Result<Self, GcpError> {
        Self::new_with_trust_anchors(TrustAnchors::platform())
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
    /// [`GcpError::ClientBuild`] when the HTTP client cannot be built: the
    /// process installed no rustls crypto provider, or `trust_anchors` are
    /// the operating system's and its store cannot be read or holds no certificate.
    pub fn new_with_trust_anchors(trust_anchors: TrustAnchors) -> Result<Self, GcpError> {
        let http = crate::outbound_http::hardened_client(&trust_anchors, |settings| settings)?;
        Ok(Self {
            endpoint: Arc::new(default_sts_endpoint()),
            http,
            trust_anchors,
            timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// Override the STS endpoint (for tests or pinned-regional
    /// deployments, though GCP STS itself is global). The endpoint must be HTTPS
    /// (plain HTTP only to a loopback host); any other is refused before a
    /// request is sent.
    pub fn with_endpoint(mut self, endpoint: Url) -> Self {
        self.endpoint = Arc::new(endpoint);
        self
    }

    /// Add settings to the HTTP client of the request: a `User-Agent`, a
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
    /// [`GcpError::ClientBuild`] when the client cannot be built with the
    /// settings.
    pub fn with_client_settings(
        mut self,
        configure: impl FnOnce(
            axess_factors::egress::ClientSettings,
        ) -> axess_factors::egress::ClientSettings,
    ) -> Result<Self, GcpError> {
        self.http = crate::outbound_http::hardened_client(&self.trust_anchors, configure)?;
        Ok(self)
    }

    /// Bound each call to `timeout` (default 30 seconds). The bound applies
    /// to the request whichever HTTP client is configured, and is itself at
    /// most
    /// [`MAX_CREDENTIAL_REQUEST_TIMEOUT`](axess_factors::egress::MAX_CREDENTIAL_REQUEST_TIMEOUT)
    /// (two minutes): a longer one is held to it.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.min(axess_factors::egress::MAX_CREDENTIAL_REQUEST_TIMEOUT);
        self
    }

    /// Borrow the STS endpoint. For diagnostics; do not use to
    /// compare config; `Url` may differ from the supplied form
    /// post-normalisation.
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Perform stage 1 of WIF: exchange `web_identity_token` for a
    /// federated GCP access token scoped against `audience` and the
    /// requested `scopes`.
    pub async fn exchange_token(
        &self,
        web_identity_token: &str,
        audience: &WorkloadIdentityPoolProvider,
        scopes: &[&str],
    ) -> Result<GcpFederatedToken, GcpError> {
        crate::outbound_http::require_https_or_loopback(&self.endpoint)
            .map_err(|reason| GcpError::Transport(reason.to_string()))?;
        let scope = scopes.join(" ");
        let form = [
            ("grant_type", STS_GRANT_TYPE),
            ("audience", audience.as_str()),
            ("scope", scope.as_str()),
            ("requested_token_type", STS_REQUESTED_TOKEN_TYPE_ACCESS),
            ("subject_token", web_identity_token),
            ("subject_token_type", STS_SUBJECT_TOKEN_TYPE_JWT),
        ];

        let mut response = self
            .http
            .post((*self.endpoint).clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .timeout(self.timeout)
            .form(&form)
            .send()
            .await
            .map_err(|e| GcpError::Transport(e.to_string()))?;

        let status = response.status();
        if !status.is_success() {
            let body = axess_factors::http_body::read_error_snippet(&mut response).await;
            return Err(GcpError::Sts {
                http_status: status.as_u16(),
                body: log_safe_snippet(&body),
            });
        }

        let body = axess_factors::http_body::read_limited(
            &mut response,
            axess_factors::http_body::MAX_TOKEN_BODY_BYTES,
        )
        .await
        .map_err(|e| GcpError::MalformedResponse(format!("STS body: {e}")))?;
        let parsed: GcpStsResponseBody = serde_json::from_slice(&body).map_err(|e| {
            GcpError::MalformedResponse(format!(
                "STS JSON: {}",
                axess_factors::http_body::log_safe_parse_error(&e)
            ))
        })?;
        if parsed.access_token.is_empty() {
            return Err(GcpError::MalformedResponse(
                "STS access_token field is empty".to_string(),
            ));
        }

        Ok(GcpFederatedToken {
            access_token: parsed.access_token,
            expires_in: parsed.expires_in,
            token_type: parsed.token_type.unwrap_or_else(|| "Bearer".to_string()),
        })
    }
}

#[derive(Debug, Deserialize)]
struct GcpStsResponseBody {
    /// Wire field. Typed [`ZeroizedString`] so the plaintext the
    /// provider sent is redacted in `Debug` and zeroed on drop: this
    /// struct is where the token first lands, and zeroing only the
    /// copy would leave the original in the heap for the process's
    /// lifetime.
    access_token: ZeroizedString,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    token_type: Option<String>,
}

// ── Service-account impersonation (stage 2) ──────────────────────────────────

/// SA-scoped access token returned by
/// [`GcpServiceAccountImpersonator::generate_access_token`].
#[derive(Debug)]
pub struct GcpServiceAccountToken {
    /// The SA access token. Zeroed on drop.
    pub access_token: ZeroizedString,
    /// RFC3339 timestamp when the token expires.
    pub expire_time: Timestamp,
}

/// Step 2 client: exchanges a federated GCP access token for an
/// SA-scoped access token via service-account impersonation. Most
/// GCP APIs require this shape rather than a raw federated token.
#[derive(Clone)]
pub struct GcpServiceAccountImpersonator {
    /// Base URL up to and including the trailing slash:
    /// `https://iamcredentials.googleapis.com/`. The per-SA path is
    /// appended at call time.
    endpoint_base: Arc<Url>,
    http: reqwest::Client,
    trust_anchors: TrustAnchors,
    timeout: Duration,
}

impl GcpServiceAccountImpersonator {
    /// Construct with the default IAM Credentials endpoint base. The default
    /// HTTP client follows no redirects and bounds connection setup to 10
    /// seconds; each request carries this client's own timeout
    /// ([`with_timeout`](Self::with_timeout)), which replaces the default
    /// client's 30-second request bound.
    ///
    /// The trust anchors are the operating system's store
    /// ([`TrustAnchors::platform`](axess_factors::egress::TrustAnchors::platform));
    /// [`new_with_trust_anchors`](Self::new_with_trust_anchors) names others.
    ///
    /// # Errors
    ///
    /// [`GcpError::ClientBuild`] when the default HTTP client cannot be built: the
    /// process installed no rustls crypto provider, or the operating system's
    /// trust store cannot be read or holds no certificate (a Linux host or container with no CA
    /// bundle; [`new_with_trust_anchors`](Self::new_with_trust_anchors) names
    /// other anchors). No client with the protections missing is built in its
    /// place.
    pub fn new() -> Result<Self, GcpError> {
        Self::new_with_trust_anchors(TrustAnchors::platform())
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
    /// [`GcpError::ClientBuild`] when the HTTP client cannot be built: the
    /// process installed no rustls crypto provider, or `trust_anchors` are
    /// the operating system's and its store cannot be read or holds no certificate.
    pub fn new_with_trust_anchors(trust_anchors: TrustAnchors) -> Result<Self, GcpError> {
        let http = crate::outbound_http::hardened_client(&trust_anchors, |settings| settings)?;
        Ok(Self {
            endpoint_base: Arc::new(default_iam_credentials_base()),
            http,
            trust_anchors,
            timeout: DEFAULT_REQUEST_TIMEOUT,
        })
    }

    /// Override the IAM Credentials endpoint base: primarily for
    /// tests pointing at wiremock. The base must be HTTPS (plain HTTP only to a
    /// loopback host); any other is refused before a request is sent.
    pub fn with_endpoint_base(mut self, mut base: Url) -> Self {
        // `Url::join` replaces the last path segment unless the path ends in
        // a slash, which would send requests beside the prefix, not under it.
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        self.endpoint_base = Arc::new(base);
        self
    }

    /// Add settings to the HTTP client of the request: a `User-Agent`, a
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
    /// [`GcpError::ClientBuild`] when the client cannot be built with the
    /// settings.
    pub fn with_client_settings(
        mut self,
        configure: impl FnOnce(
            axess_factors::egress::ClientSettings,
        ) -> axess_factors::egress::ClientSettings,
    ) -> Result<Self, GcpError> {
        self.http = crate::outbound_http::hardened_client(&self.trust_anchors, configure)?;
        Ok(self)
    }

    /// Bound each call to `timeout` (default 30 seconds). The bound applies
    /// to the request whichever HTTP client is configured, and is itself at
    /// most
    /// [`MAX_CREDENTIAL_REQUEST_TIMEOUT`](axess_factors::egress::MAX_CREDENTIAL_REQUEST_TIMEOUT)
    /// (two minutes): a longer one is held to it.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.min(axess_factors::egress::MAX_CREDENTIAL_REQUEST_TIMEOUT);
        self
    }

    /// Borrow the endpoint base.
    pub fn endpoint_base(&self) -> &Url {
        &self.endpoint_base
    }

    /// Impersonate `service_account_email` using `federated_token`
    /// as bearer, requesting an SA token with the given `scopes` and
    /// optional `lifetime_seconds` (GCP default 3600, max 43200).
    pub async fn generate_access_token(
        &self,
        federated_token: &str,
        service_account_email: &str,
        scopes: &[&str],
        lifetime_seconds: Option<u32>,
    ) -> Result<GcpServiceAccountToken, GcpError> {
        crate::outbound_http::require_https_or_loopback(&self.endpoint_base)
            .map_err(|reason| GcpError::Transport(reason.to_string()))?;
        let path = format!(
            "v1/projects/-/serviceAccounts/{}:generateAccessToken",
            super::encode_path_segment(service_account_email)
        );
        let url = self
            .endpoint_base
            .join(&path)
            .map_err(|e| GcpError::MalformedResponse(format!("URL join: {e}")))?;

        let body = GenerateAccessTokenRequest {
            scope: scopes.iter().map(|s| s.to_string()).collect(),
            lifetime: lifetime_seconds.map(|secs| format!("{secs}s")),
        };

        let mut response = self
            .http
            .post(url)
            .header(AUTHORIZATION, format!("Bearer {federated_token}"))
            .timeout(self.timeout)
            .json(&body)
            .send()
            .await
            .map_err(|e| GcpError::Transport(e.to_string()))?;

        let status = response.status();
        if !status.is_success() {
            let body = axess_factors::http_body::read_error_snippet(&mut response).await;
            return Err(GcpError::IamCredentials {
                http_status: status.as_u16(),
                body: log_safe_snippet(&body),
            });
        }

        let body = axess_factors::http_body::read_limited(
            &mut response,
            axess_factors::http_body::MAX_TOKEN_BODY_BYTES,
        )
        .await
        .map_err(|e| GcpError::MalformedResponse(format!("IAM Credentials body: {e}")))?;
        let parsed: GenerateAccessTokenResponse = serde_json::from_slice(&body).map_err(|e| {
            GcpError::MalformedResponse(format!(
                "IAM Credentials JSON: {}",
                axess_factors::http_body::log_safe_parse_error(&e)
            ))
        })?;
        if parsed.access_token.is_empty() {
            return Err(GcpError::MalformedResponse(
                "IAM Credentials accessToken field is empty".to_string(),
            ));
        }
        // The endpoint's text: read to the grammar of RFC 3339 alone.
        let expire_time = Timestamp::parse_rfc3339_strict(&parsed.expire_time)
            .map_err(|e| GcpError::MalformedResponse(format!("expireTime not RFC3339: {e}")))?;

        Ok(GcpServiceAccountToken {
            access_token: parsed.access_token,
            expire_time,
        })
    }
}

#[derive(Debug, Serialize)]
struct GenerateAccessTokenRequest {
    scope: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lifetime: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GenerateAccessTokenResponse {
    /// Wire field. Typed [`ZeroizedString`] so the plaintext the
    /// provider sent is redacted in `Debug` and zeroed on drop: this
    /// struct is where the token first lands, and zeroing only the
    /// copy would leave the original in the heap for the process's
    /// lifetime.
    access_token: ZeroizedString,
    expire_time: String,
}

// ── Errors ───────────────────────────────────────────────────────────────────

/// Error from a GCP WIF call (either stage).
#[derive(Debug, thiserror::Error)]
pub enum GcpError {
    /// TLS / DNS / connection-level failure.
    #[error("GCP transport error: {0}")]
    Transport(String),
    /// Stage 1 (STS token exchange) returned non-2xx.
    #[error("GCP STS error (HTTP {http_status}): {body}")]
    Sts {
        /// HTTP status on the STS response.
        http_status: u16,
        /// The response body, its first KiB, with every character
        /// [`escapes`](axess_identity::log_text::escapes) names (control
        /// characters, the line and paragraph separators, bidirectional
        /// controls, zero-width characters, the byte order mark, the Hangul
        /// fillers) escaped, so it cannot forge a log line.
        body: String,
    },
    /// Stage 2 (IAM Credentials impersonation) returned non-2xx.
    #[error("GCP IAM Credentials error (HTTP {http_status}): {body}")]
    IamCredentials {
        /// HTTP status on the IAM Credentials response.
        http_status: u16,
        /// The response body, its first KiB, with every character
        /// [`escapes`](axess_identity::log_text::escapes) names (control
        /// characters, the line and paragraph separators, bidirectional
        /// controls, zero-width characters, the byte order mark, the Hangul
        /// fillers) escaped, so it cannot forge a log line.
        body: String,
    },
    /// 2xx response that did not parse as the expected shape.
    #[error("malformed GCP response: {0}")]
    MalformedResponse(String),
    /// The default HTTP client could not be built; nothing is sent. See
    /// [`ClientBuildError`](crate::ClientBuildError).
    #[error(transparent)]
    ClientBuild(#[from] crate::ClientBuildError),
}

#[cfg(test)]
mod tests;
