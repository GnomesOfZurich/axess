//! Bearer JWT workload authentication: the check of axess-core's bearer
//! level (`bearer` feature).
//!
//! Validates JWT bearer tokens from the `Authorization: Bearer <token>` header
//! against configured issuers and JWKS endpoints. Maps verified claims to a
//! [`BearerWorkload`] that handlers and Cedar policies can inspect.
//! Co-located with the JWT validation primitives it depends on.
//!
//! # Use cases
//!
//! - **SPIFFE JWT-SVID**: service mesh identity (Envoy, Istio).
//! - **Kubernetes Service Account tokens**: projected volume JWTs.
//! - **GitHub Actions OIDC**: CI pipeline identity for deployment gates.
//! - **AI agent tokens**: LLM tool-use identity for audit attribution.
//!
//! # Architecture
//!
//! [`BearerTokenCheck`] is the check of the bearer level of axess-core's
//! stack, which `stack.bearer_tokens(check, routes)` applies to the routes
//! it covers. On each request it:
//!
//! 1. Extracts the `Authorization: Bearer <token>` header.
//! 2. Decodes the JWT header to find the `kid`.
//! 3. Verifies the signature against the key set configured for the issuer
//!    (a snapshot the caller refreshes; the check does not fetch or cache),
//!    under the issuer's [JWS policy](crate::jwt::policy::JwsPolicy): its
//!    algorithms, and RSA keys of at least its floor.
//! 4. Validates standard claims (`exp`, `nbf` against the configured
//!    [`Clock`], `iss`, `aud`) and, for an issuer that
//!    names one, the JOSE `typ` header.
//! 5. Leaves the token's [`BearerWorkload`] for the routes to read.
//!
//! A token the check does not accept is answered `401`. A request without a
//! bearer token passes on: a handler that takes `Option<BearerWorkload>`
//! reads `None` for it, and one that takes `BearerWorkload` answers it `401`
//! ([`MissingBearerToken`]). Cedar policies can require a workload through
//! a `Workload` entity type.
//!
//! # No sessions
//!
//! This path is explicitly sessionless. Service-to-service calls don't
//! need cookie-based session state; the JWT *is* the credential on every
//! request. There is no session store interaction.

use crate::jwt::validation::{self, JwsPolicy, JwtError, ValidationConfig};
use axess_clock::{Clock, SystemClock};
use jsonwebtoken::jwk::JwkSet;
use serde::Serialize;
use std::cell::Cell;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::Arc;

// ── BearerWorkload ───────────────────────────────────────────────────────────

/// The workload a verified bearer JWT names.
///
/// Under axess-core's stack it is an extractor of the bearer level, the
/// routes of `stack.bearer_tokens(..)`, and of no other level, where it does
/// not compile; `Option<BearerWorkload>` reads `None` for a request that
/// carried no token. [`validate_bearer_token`] answers it too.
///
/// It is not a value of the request's extensions (it is not `Sync`), so a
/// read of it there does not compile. Hold it by value, across an `.await`
/// included: its accessors hand out owned values.
///
/// ```
/// use axess_factors::bearer::BearerWorkload;
///
/// async fn handler(workload: BearerWorkload) -> String {
///     format!("request from {}", workload.subject())
/// }
/// # use axess_factors::bearer::{BearerConfig, BearerIssuerConfig, validate_bearer_token};
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/doc_issuer/mod.rs"));
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let idp = ExampleIssuer::new()?;
/// # let jwks = std::sync::Arc::new(idp.jwks()?);
/// # let issuer = BearerIssuerConfig::new("https://idp.example.com", "example-api", jwks);
/// # let clock = std::sync::Arc::new(axess_clock::testing::MockClock::at_reference());
/// # let config = BearerConfig::new(vec![issuer]).with_clock(clock);
/// # let header = format!("Bearer {}", idp.token(serde_json::json!({ "sub": "billing" }))?);
/// # let workload = validate_bearer_token(Some(&header), &config)?.ok_or("no token")?;
/// # assert_eq!(handler(workload).await, "request from billing");
/// # Ok(())
/// # }
/// ```
///
/// It serialises as its subject, issuer, audiences and claims, for an audit
/// record or a forwarded context. It does not deserialise: a workload comes
/// only from a token that verified.
///
/// For Cedar integration, map the subject to a `Workload::"{subject}"`
/// entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BearerWorkload {
    subject: String,
    issuer: String,
    audiences: Vec<String>,
    claims: HashMap<String, String>,
    #[serde(skip)]
    not_sync: PhantomData<Cell<()>>,
}

impl BearerWorkload {
    /// The `sub` claim: identifies the workload (a SPIFFE ID, a Kubernetes
    /// service account, a GitHub repository slug).
    pub fn subject(&self) -> String {
        self.subject.clone()
    }

    /// The `iss` claim: which identity provider minted the token.
    pub fn issuer(&self) -> String {
        self.issuer.clone()
    }

    /// The `aud` claim's values: the intended recipients.
    pub fn audiences(&self) -> Vec<String> {
        self.audiences.clone()
    }

    /// The claims of the token the issuer's configuration names in
    /// [`BearerIssuerConfig::with_extra_claims`] that are strings (for
    /// policy decisions: `github.repository`, `kubernetes.namespace`).
    pub fn claims(&self) -> HashMap<String, String> {
        self.claims.clone()
    }

    /// The issuer and the subject, lent to `f`: what a key per workload,
    /// such as a rate limiter's, is formatted from with no copy of either.
    /// The loan ends when `f` returns, so nothing borrowed from the
    /// workload is held across an `.await`.
    pub fn with_issuer_and_subject<R>(&self, f: impl FnOnce(&str, &str) -> R) -> R {
        f(&self.issuer, &self.subject)
    }
}

// ── Audience ─────────────────────────────────────────────────────────────────

/// The `aud` an issuer's tokens must name, as
/// [`BearerIssuerConfig::audience`] reads it back.
///
/// There is no silent way to skip the audience check: a token minted for
/// any other service of the same issuer verifies against the same JWKS, so
/// without a pin that service's token is accepted here. An issuer pins one
/// through [`BearerIssuerConfig::new`]; skipping it is spelled
/// [`BearerIssuerConfig::any_audience_dangerous`] and nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Audience {
    /// The token's `aud` must contain exactly this value.
    Exact(String),
    /// Accept a token for any audience. Dangerous: every token the issuer
    /// mints for any of its relying parties is accepted here, so a service
    /// that can obtain one can act as the workload it names. Only for an
    /// issuer that mints tokens for this application alone, and every call
    /// that adds such an issuer to a [`BearerConfig`] warns about it.
    AnyDangerous,
}

impl Audience {
    /// The pinned value, or `None` under [`Audience::AnyDangerous`].
    pub fn exact(&self) -> Option<&str> {
        match self {
            Self::Exact(audience) => Some(audience),
            Self::AnyDangerous => None,
        }
    }
}

impl From<String> for Audience {
    fn from(audience: String) -> Self {
        Self::Exact(audience)
    }
}

impl From<&str> for Audience {
    fn from(audience: &str) -> Self {
        Self::Exact(audience.to_string())
    }
}

// ── BearerIssuerConfig ───────────────────────────────────────────────────────

/// Configuration for a single trusted JWT issuer.
///
/// Multiple issuers can be configured (e.g. one for SPIFFE, one for GitHub
/// Actions). The check tries each issuer whose `issuer` matches the token's
/// `iss`.
///
/// The audience is private: an issuer pins one ([`new`](Self::new)) or is
/// built to accept any ([`any_audience_dangerous`](Self::any_audience_dangerous)),
/// and it cannot be switched to any audience after it was built. An issuer
/// joins a [`BearerConfig`] only through calls that warn about one with no
/// pin.
#[derive(Debug, Clone)]
pub struct BearerIssuerConfig {
    /// Expected `iss` claim value. Tokens whose `iss` doesn't match
    /// are skipped (tried against the next issuer).
    pub issuer: String,
    /// Expected `aud` value; see [`audience`](Self::audience).
    audience: Audience,
    /// JWKS key set for this issuer. Typically fetched at startup and
    /// refreshed periodically via a background task.
    pub jwks: Arc<JwkSet>,
    /// Additional claim names to capture into [`BearerWorkload::claims`].
    /// Only top-level string-valued claims are captured.
    pub extra_claims: Vec<String>,
    /// The JOSE `typ` a token must carry; `None` does not read it.
    expected_typ: Option<String>,
    /// Whether the issuer's tokens are access tokens, whose `typ` a profile
    /// assigns ([`BearerConfig::with_access_token_typ`]).
    access_tokens: bool,
    /// The algorithms the issuer's tokens may be signed with, and the
    /// smallest RSA key they verify under; see [`with_policy`](Self::with_policy).
    policy: JwsPolicy,
}

impl BearerIssuerConfig {
    /// A trusted issuer whose tokens must name `audience`, verified against
    /// `jwks` under [`JwsPolicy::default()`], with no extra claims captured
    /// and no `typ` required.
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>, jwks: Arc<JwkSet>) -> Self {
        issuer_config(issuer.into(), Audience::Exact(audience.into()), jwks)
    }

    /// A trusted issuer whose tokens are accepted for any audience.
    ///
    /// Dangerous: every token the issuer mints for any of its relying
    /// parties is accepted here, so a service that can obtain one can act as
    /// the workload it names. Only for an issuer that mints tokens for this
    /// application alone. [`BearerConfig::new`], [`BearerConfig::with_issuer`]
    /// and [`BearerConfig::push_issuer`] each log a warning for such an
    /// issuer.
    pub fn any_audience_dangerous(issuer: impl Into<String>, jwks: Arc<JwkSet>) -> Self {
        issuer_config(issuer.into(), Audience::AnyDangerous, jwks)
    }

    /// The `aud` the issuer's tokens must name. Under [`Audience::Exact`] the
    /// token's `aud` must contain the value; [`Audience::AnyDangerous`] skips
    /// the check.
    pub fn audience(&self) -> &Audience {
        &self.audience
    }

    /// Capture these top-level string claims into
    /// [`BearerWorkload::claims`].
    #[must_use]
    pub fn with_extra_claims(
        mut self,
        claims: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.extra_claims = claims.into_iter().map(Into::into).collect();
        self
    }

    /// Require the token's JOSE `typ` header to be `typ`, compared as RFC
    /// 7515 compares media types (without regard to case, with or without
    /// the `application/` prefix). A token of another type, or of none, is
    /// refused.
    ///
    /// An issuer of access tokens names `at+jwt` (RFC 9068), so an ID token
    /// or another token the issuer signs for the same audience is not
    /// accepted as one. A workload token, such as a JWT-SVID, carries `JWT`
    /// or no `typ` at all; leave its issuer without one.
    #[must_use]
    pub fn with_typ(mut self, typ: impl Into<String>) -> Self {
        self.expected_typ = Some(typ.into());
        self
    }

    /// The `typ` the issuer's tokens must carry, or `None` when it is not
    /// read.
    pub fn expected_typ(&self) -> Option<&str> {
        self.expected_typ.as_deref()
    }

    /// Mark the issuer as one whose tokens are access tokens, so the `typ`
    /// an access token carries is assigned to it by
    /// [`BearerConfig::with_access_token_typ`] (which the strict security
    /// profile calls with `at+jwt`), whether it joins the configuration
    /// before that call or after it. An issuer left unmarked, such as a
    /// workload issuer, keeps the `typ` it was given, or none.
    #[must_use]
    pub fn issues_access_tokens(mut self) -> Self {
        self.access_tokens = true;
        self
    }

    /// Whether the issuer was marked with
    /// [`issues_access_tokens`](Self::issues_access_tokens).
    pub fn is_access_token_issuer(&self) -> bool {
        self.access_tokens
    }

    /// Verify the issuer's tokens under `policy` in place of
    /// [`JwsPolicy::default()`]: its algorithms alone, and RSA keys of at
    /// least its floor. A token signed otherwise, or by a smaller RSA key of
    /// the issuer's set, is refused.
    ///
    /// The default holds `RS256`, `RS384`, `RS512`, `PS256`, `PS384`,
    /// `PS512`, `ES256` and `ES384`, with RSA keys of at least 2048 bits.
    /// Narrow it to what the issuer signs with
    /// ([`JwsPolicy::restrict_to`]), to the CNSA transition set
    /// ([`JwsPolicy::cnsa_transition`]), or name `EdDSA` for an issuer that
    /// signs with Ed25519.
    #[must_use]
    pub fn with_policy(mut self, policy: JwsPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The policy the issuer's tokens verify under, set by
    /// [`with_policy`](Self::with_policy).
    pub fn policy(&self) -> &JwsPolicy {
        &self.policy
    }
}

/// An issuer of `audience` under the default JWS policy, with no extra claims
/// captured, no `typ` required and not marked as issuing access tokens: what
/// both constructors build.
fn issuer_config(issuer: String, audience: Audience, jwks: Arc<JwkSet>) -> BearerIssuerConfig {
    BearerIssuerConfig {
        issuer,
        audience,
        jwks,
        extra_claims: Vec::new(),
        expected_typ: None,
        access_tokens: false,
        policy: JwsPolicy::default(),
    }
}

// ── BearerConfig ─────────────────────────────────────────────────────────────

/// Configuration for the bearer-token check.
///
/// The issuer list is private, so every issuer joins it through
/// [`new`](Self::new), [`with_issuer`](Self::with_issuer) or
/// [`push_issuer`](Self::push_issuer), each of which warns about an issuer
/// with no audience pin.
#[derive(Clone)]
pub struct BearerConfig {
    /// Trusted issuers. A token is accepted if its `iss` matches any
    /// issuer in this list AND the signature verifies against that
    /// issuer's JWKS.
    issuers: Vec<BearerIssuerConfig>,
    /// Clock `exp` and `nbf` are judged against. [`SystemClock`] unless
    /// replaced through [`with_clock`](Self::with_clock).
    clock: Arc<dyn Clock>,
    /// The `typ` required of every issuer marked as issuing access tokens,
    /// those added later included; see
    /// [`with_access_token_typ`](Self::with_access_token_typ).
    access_token_typ: Option<String>,
}

/// Warn about an issuer that accepts a token for any audience, as every
/// call that adds one to a [`BearerConfig`] does.
fn warn_if_unpinned(issuer: &BearerIssuerConfig) {
    if issuer.audience == Audience::AnyDangerous {
        tracing::warn!(
            target: "axess::factors::bearer",
            issuer = %issuer.issuer,
            "bearer issuer has no audience pin: a token minted for any other service \
             of this issuer is accepted"
        );
    }
}

impl BearerConfig {
    /// Configuration trusting `issuers`, judging token lifetimes on the
    /// system clock. Logs a warning for every issuer with no audience pin.
    pub fn new(issuers: Vec<BearerIssuerConfig>) -> Self {
        issuers.iter().for_each(warn_if_unpinned);
        Self {
            issuers,
            clock: Arc::new(SystemClock),
            access_token_typ: None,
        }
    }

    /// Also trust `issuer`, after those already configured. Logs a warning
    /// when it has no audience pin, as [`new`](Self::new) does. An issuer
    /// marked with [`BearerIssuerConfig::issues_access_tokens`] is assigned
    /// the access-token `typ` when one was set
    /// ([`with_access_token_typ`](Self::with_access_token_typ)).
    #[must_use]
    pub fn with_issuer(mut self, issuer: BearerIssuerConfig) -> Self {
        self.push_issuer(issuer);
        self
    }

    /// [`with_issuer`](Self::with_issuer) in place, for a configuration
    /// built up in a loop.
    pub fn push_issuer(&mut self, mut issuer: BearerIssuerConfig) {
        warn_if_unpinned(&issuer);
        if let (true, Some(typ)) = (issuer.access_tokens, &self.access_token_typ) {
            issuer.expected_typ = Some(typ.clone());
        }
        self.issuers.push(issuer);
    }

    /// Stop trusting every issuer for which `keep` returns `false`, leaving
    /// the others in their order and the clock and the access-token `typ` as
    /// they were. To change an issuer, remove it here and add the changed
    /// one through [`push_issuer`](Self::push_issuer), which warns about it
    /// and assigns it the `typ` as for any issuer added.
    pub fn retain_issuers(&mut self, keep: impl FnMut(&BearerIssuerConfig) -> bool) {
        self.issuers.retain(keep);
    }

    /// The trusted issuers, in the order they are tried.
    pub fn issuers(&self) -> &[BearerIssuerConfig] {
        &self.issuers
    }

    /// Require `typ` of the tokens of every issuer marked with
    /// [`BearerIssuerConfig::issues_access_tokens`], over any `typ` it named
    /// (two types have no order, so the later one is taken): of those
    /// already configured, and of those added later through
    /// [`with_issuer`](Self::with_issuer) or
    /// [`push_issuer`](Self::push_issuer). Unmarked issuers are left as they
    /// are. The strict security profile applies it with `at+jwt`.
    #[must_use]
    pub fn with_access_token_typ(mut self, typ: impl Into<String>) -> Self {
        let typ = typ.into();
        for issuer in self.issuers.iter_mut().filter(|i| i.access_tokens) {
            issuer.expected_typ = Some(typ.clone());
        }
        self.access_token_typ = Some(typ);
        self
    }

    /// Judge `exp` and `nbf` against `clock`. Pass a `MockClock` to drive
    /// token expiry deterministically.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl std::fmt::Debug for BearerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BearerConfig")
            .field("issuers", &self.issuers)
            .field("access_token_typ", &self.access_token_typ)
            .finish_non_exhaustive()
    }
}

// ── Validation logic ─────────────────────────────────────────────────────────

/// Extract and validate a bearer token against the configured issuers.
///
/// Returns `Ok(Some(identity))` on success, `Ok(None)` when no bearer
/// token is present, `Err` on validation failure, including a header that
/// names the Bearer scheme and carries no token.
///
/// ```
/// use axess_factors::bearer::{BearerConfig, BearerIssuerConfig, validate_bearer_token};
/// use std::sync::Arc;
///
/// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/doc_issuer/mod.rs"));
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let idp = ExampleIssuer::new()?;
/// # let jwks = Arc::new(idp.jwks()?);
/// # let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
/// # let token = idp.token(serde_json::json!({ "sub": "billing", "namespace": "payments" }))?;
/// // `jwks` is the issuer's key set, which you fetch and refresh.
/// let issuer = BearerIssuerConfig::new("https://idp.example.com", "example-api", jwks)
///     .with_extra_claims(["namespace"]);
/// let config = BearerConfig::new(vec![issuer]).with_clock(clock);
///
/// let header = format!("Bearer {token}");
/// let workload = validate_bearer_token(Some(&header), &config)?.ok_or("no token")?;
/// assert_eq!(workload.subject(), "billing");
/// assert_eq!(workload.claims()["namespace"], "payments");
///
/// // No bearer token is no workload; a token that does not verify is an error.
/// assert!(validate_bearer_token(None, &config)?.is_none());
/// let foreign = ExampleIssuer::new()?.token(serde_json::json!({ "sub": "billing" }))?;
/// assert!(validate_bearer_token(Some(&format!("Bearer {foreign}")), &config).is_err());
/// # Ok(())
/// # }
/// ```
pub fn validate_bearer_token(
    authorization_header: Option<&str>,
    config: &BearerConfig,
) -> Result<Option<BearerWorkload>, BearerError> {
    let token = match extract_bearer_token(authorization_header)? {
        Some(t) => t,
        None => return Ok(None),
    };

    // Decode payload to read `iss` without signature verification.
    let payload =
        crate::jwt::claims::decode_jwt_payload(token).map_err(BearerError::InvalidToken)?;

    let iss = payload
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or(BearerError::MissingIssuer)?;

    // Several configs may name one issuer (an old and a new key set, one per
    // audience): the token is accepted by the first that verifies it, and
    // refused with the first one's reason when none does.
    let mut first_error = None;
    let mut verified = None;
    for issuer_cfg in config.issuers.iter().filter(|c| c.issuer == iss) {
        // Verify signature against the issuer's JWKS.
        let mut validation_config = ValidationConfig::new();
        validation_config.audience = issuer_cfg.audience.exact().map(String::from);
        // `AnyDangerous` is the configured decision to accept any audience.
        validation_config.allow_any_audience = issuer_cfg.audience == Audience::AnyDangerous;
        // The issuer was chosen by the token's own `iss`, so pinning it adds
        // nothing against a forged claim, but it makes `iss` a required claim
        // checked by the same code path as every other verifier, rather than a
        // string compared once above.
        validation_config.issuer = Some(issuer_cfg.issuer.clone());
        match validation::verify_jwt_with_typ(
            token,
            &issuer_cfg.jwks,
            &validation_config,
            &issuer_cfg.policy,
            &*config.clock,
            issuer_cfg.expected_typ.as_deref(),
        ) {
            Ok(claims) => {
                verified = Some((issuer_cfg, claims));
                break;
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    let Some((issuer_cfg, claims)) = verified else {
        return Err(match first_error {
            Some(e) => BearerError::Jwt(JwtVerificationError::from(e)),
            None => BearerError::UntrustedIssuer(echo_issuer(iss)),
        });
    };

    // Extract identity fields.
    let subject = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .ok_or(BearerError::MissingSubject)?
        .to_string();

    let audiences = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => vec![s.clone()],
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    };

    // Capture extra claims.
    let mut extra = HashMap::new();
    for key in &issuer_cfg.extra_claims {
        if let Some(serde_json::Value::String(v)) = claims.get(key.as_str()) {
            extra.insert(key.clone(), v.clone());
        }
    }

    Ok(Some(BearerWorkload {
        subject,
        issuer: iss.to_string(),
        audiences,
        claims: extra,
        not_sync: PhantomData,
    }))
}

/// Extract the token from `Authorization: Bearer <token>`. The scheme is
/// case-insensitive (RFC 7235 section 2.1), any whitespace may separate it
/// from the token, and whitespace around the token is not part of it.
///
/// `Ok(None)` is a header that names another scheme, or none. A header that
/// names the Bearer scheme and carries no token is malformed, not absent, and
/// is refused.
fn extract_bearer_token(header: Option<&str>) -> Result<Option<&str>, BearerError> {
    let Some(value) = header else {
        return Ok(None);
    };
    let (scheme, rest) = match value.split_once(|c: char| c.is_ascii_whitespace()) {
        Some(parts) => parts,
        None => (value, ""),
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Ok(None);
    }
    match rest.trim() {
        "" => Err(BearerError::InvalidToken(
            "the Bearer scheme carries no token".to_string(),
        )),
        token => Ok(Some(token)),
    }
}

// ── BearerError ──────────────────────────────────────────────────────────────

/// Opaque wrapper around internal JWT verification errors. The inner
/// type is `pub(crate)` to avoid leaking `jsonwebtoken` types through
/// the public API.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct JwtVerificationError(String);

impl From<JwtError> for JwtVerificationError {
    fn from(e: JwtError) -> Self {
        Self(e.to_string())
    }
}

/// The most of an unverified `iss` an error carries, in bytes.
pub const MAX_ISSUER_ECHO_BYTES: usize = 128;

/// An unverified `iss` as an error may carry it: every character
/// [`escapes`](crate::log_text::escapes) names (control characters, the line
/// and paragraph separators, bidirectional controls, zero-width characters,
/// the byte order mark, the Hangul fillers) escaped, and the whole cut to
/// [`MAX_ISSUER_ECHO_BYTES`] bytes at a character boundary (the mark of the
/// cut included), so a forged issuer neither floods a log line nor forges
/// another one.
fn echo_issuer(iss: &str) -> String {
    crate::log_text::log_safe(iss, MAX_ISSUER_ECHO_BYTES)
}

/// Errors from bearer token validation.
#[derive(Debug, thiserror::Error)]
pub enum BearerError {
    /// The token could not be decoded (malformed JWT).
    #[error("invalid bearer token: {0}")]
    InvalidToken(String),

    /// The token has no `iss` claim.
    #[error("bearer token missing `iss` claim")]
    MissingIssuer,

    /// The token's `iss` doesn't match any configured issuer. The text is the
    /// token's own, unverified, so it is cut to [`MAX_ISSUER_ECHO_BYTES`]
    /// bytes and every character [`escapes`](crate::log_text::escapes) names
    /// (control characters, the line and paragraph separators, bidirectional
    /// controls, zero-width characters, the byte order mark, the Hangul
    /// fillers) is escaped before it is carried.
    #[error("untrusted issuer: {0}")]
    UntrustedIssuer(String),

    /// The token has no `sub` claim.
    #[error("bearer token missing `sub` claim")]
    MissingSubject,

    /// JWT signature or claim validation failed.
    #[error("JWT validation: {0}")]
    Jwt(#[from] JwtVerificationError),
}

// ── The check ────────────────────────────────────────────────────────────────

/// The bearer-token check of axess-core's stack: `stack.bearer_tokens(check,
/// routes)` applies it to the routes it covers, which then read the token's
/// [`BearerWorkload`].
///
/// A token it does not accept is answered `401` with a fixed body and the
/// RFC 6750 challenge, the same whatever the reason ([`BearerError`]'s
/// response). A request without a bearer token passes on.
#[derive(Clone, Debug)]
pub struct BearerTokenCheck {
    config: Arc<BearerConfig>,
}

impl BearerTokenCheck {
    /// A check trusting the issuers of `config`.
    pub fn new(config: BearerConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }

    /// Judge `exp` and `nbf` against `clock`, replacing the one the
    /// configuration carried.
    #[must_use]
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
        let config = (*self.config).clone().with_clock(clock);
        Self {
            config: Arc::new(config),
        }
    }

    /// What the check makes of a request's headers: the workload of the
    /// token it accepts, `None` when the request carries no bearer token,
    /// or why it refuses the token. An `Authorization` header that is not
    /// text carries a credential nobody can read, and is refused, not taken
    /// for an absent one.
    ///
    /// # Errors
    ///
    /// [`BearerError`] for a token the check does not accept.
    pub fn verify(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<Option<BearerWorkload>, BearerError> {
        let header = match headers.get(axum::http::header::AUTHORIZATION) {
            None => None,
            Some(value) => Some(value.to_str().map_err(|_| {
                BearerError::InvalidToken("the Authorization header is not text".to_string())
            })?),
        };
        validate_bearer_token(header, &self.config)
    }
}

/// The `401` for a bearer token that did not validate: a fixed body and the
/// RFC 6750 challenge, the same whatever the reason, which stays in the log:
/// a body that said which check failed (an unknown `kid`, the audience, the
/// lifetime) would be a probe for an attacker.
impl axum::response::IntoResponse for BearerError {
    fn into_response(self) -> axum::response::Response {
        let mut response =
            axum::response::Response::new(axum::body::Body::from(r#"{"error":"invalid_token"}"#));
        *response.status_mut() = axum::http::StatusCode::UNAUTHORIZED;
        let headers = response.headers_mut();
        headers.insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static(r#"Bearer error="invalid_token""#),
        );
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
        response
    }
}

/// The answer a reader of [`BearerWorkload`] gives a request that carried no
/// bearer token: `401` with the RFC 6750 challenge `Bearer`, which names no
/// error, as a request with no credential gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MissingBearerToken;

impl axum::response::IntoResponse for MissingBearerToken {
    fn into_response(self) -> axum::response::Response {
        let mut response =
            axum::response::IntoResponse::into_response(axum::http::StatusCode::UNAUTHORIZED);
        response.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Bearer"),
        );
        response
    }
}

#[cfg(test)]
mod tests;
