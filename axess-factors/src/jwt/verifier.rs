//! Fluent JWT verifier builder over [`super::validation::verify_jwt`].
//!
//! Adds typed claim deserialisation, `iss` pinning, clock-skew tuning,
//! `nbf` requirement, and an optional pluggable replay-store for `jti`
//! protection. Layered on top of the shared verification primitive so
//! its consumers (OAuth, back-channel logout, workload identity) can
//! opt in to the richer surface without re-implementing signature
//! plumbing.

use crate::jwt::policy::JwsPolicy;
use crate::jwt::validation::{JwtError, KeyChoice, ValidationConfig, verify_jwt_choosing};
use axess_clock::{Clock, SystemClock};
#[cfg(feature = "jwt-svid")]
use jsonwebtoken::Algorithm;
use jsonwebtoken::jwk::JwkSet;
use serde::de::DeserializeOwned;
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// The most bytes of a replay key (a token's issuer and its `jti`) that an
/// error or a log line carries.
pub const MAX_JTI_ECHO_BYTES: usize = 128;

/// A replay key as an error or a log line may carry it. The issuer and the
/// `jti` in it are the token's own text, as long as the token allows:
/// every character [`escapes`](crate::log_text::escapes) names (control
/// characters, the line and paragraph separators, bidirectional controls,
/// zero-width characters, the byte order mark, the Hangul fillers) is
/// escaped and the whole is cut to [`MAX_JTI_ECHO_BYTES`] bytes at a
/// character boundary,
/// the mark of the cut included.
fn echo_jti(jti: &str) -> String {
    crate::log_text::log_safe(jti, MAX_JTI_ECHO_BYTES)
}

/// The replay key a [`JtiReplayError::AlreadyUsed`] carries: the token's
/// own text, escaped and cut to [`MAX_JTI_ECHO_BYTES`] bytes.
///
/// Only [`JtiReplayError::already_used`] builds one, so the variant cannot
/// be filled with a key as the token wrote it. Neither of these compiles.
/// The error codes are named for the reader: rustdoc on this toolchain
/// does not check them, and the proof is the crate's ui test
/// (`tests/replayed_jti_unconstructible.rs`), which holds each case to its
/// recorded compiler error.
///
/// ```compile_fail,E0308
/// use axess_factors::jwt::verifier::JtiReplayError;
///
/// let _ = JtiReplayError::AlreadyUsed(String::from("the key as the token wrote it"));
/// ```
///
/// ```compile_fail,E0423
/// use axess_factors::jwt::verifier::ReplayedJti;
///
/// let _ = ReplayedJti(String::from("the key as the token wrote it"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedJti(String);

impl ReplayedJti {
    /// The key as it is kept: escaped, and no longer than
    /// [`MAX_JTI_ECHO_BYTES`] bytes.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ReplayedJti {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors raised by a [`JtiReplayStore`].
#[derive(Debug, thiserror::Error)]
pub enum JtiReplayError {
    /// The token's `jti` has been seen within its acceptance window:
    /// replay detected, reject.
    ///
    /// Built by [`already_used`](Self::already_used) and by nothing else:
    /// what it carries is a [`ReplayedJti`], an escaped copy of the key cut
    /// to [`MAX_JTI_ECHO_BYTES`] bytes, which has no other constructor.
    #[error("JWT `jti` already used: {0}")]
    AlreadyUsed(ReplayedJti),

    /// The sender holds all the records the store keeps for one sender, so
    /// this one was not recorded. It says something about the sender and
    /// nothing about the store, which answers every other.
    #[error("the sender holds its share of the JTI replay store")]
    SenderFull,

    /// Storage failure independent of replay detection (e.g. backend
    /// connection lost). The token is refused, as [`JwtError::ReplayStore`].
    #[error("JTI replay store error: {0}")]
    Backend(String),
}

impl JtiReplayError {
    /// The refusal of a key that was already recorded. The key is the
    /// token's own text, so the error keeps it escaped and cut to
    /// [`MAX_JTI_ECHO_BYTES`] bytes rather than whole.
    ///
    /// ```
    /// use axess_factors::jwt::verifier::{JtiReplayError, MAX_JTI_ECHO_BYTES};
    ///
    /// let key = format!("tok\n{}", "x".repeat(4096));
    /// let JtiReplayError::AlreadyUsed(kept) = JtiReplayError::already_used(&key) else {
    ///     unreachable!()
    /// };
    /// assert!(kept.as_str().len() <= MAX_JTI_ECHO_BYTES);
    /// assert!(kept.as_str().starts_with("tok\\n"));
    /// ```
    pub fn already_used(jti: &str) -> Self {
        Self::AlreadyUsed(ReplayedJti(echo_jti(jti)))
    }
}

/// Pluggable backend that records `jti` claims and rejects re-use.
///
/// A record is a sender and a `jti` together. Implementations should
/// atomically check whether the record is already held (return
/// [`JtiReplayError::already_used`]) and, if not, persist it with the
/// supplied `ttl` so the entry can be GC'd after the token expires.
/// In-memory backends are fine for single-process deployments;
/// multi-instance services should back the store on a shared key/value
/// store (Valkey, etc.).
///
/// The sender names who sent the value: [`JwtVerifier`] hands in the
/// token's issuer, its length before it; the DPoP verifier the proof's key
/// thumbprint; device-key request proofs their own namespace and the key's
/// thumbprint, and no tenant, since one key may be registered in several.
/// Each ends with a separator or starts with a length, so a store that keeps
/// one key per record keys it by the sender and the `jti` joined. A store
/// that bounds what it holds bounds what one sender may hold apart, so one
/// sender cannot fill it for every other (`MemoryJtiReplayStore` in
/// axess-core does), and refuses a sender at its share with
/// [`JtiReplayError::SenderFull`].
///
/// The sender and the `jti` are the token's own text, as long as the token
/// made them. A store that logs them, or puts them in a
/// [`JtiReplayError::Backend`] message, cuts and escapes them first.
pub trait JtiReplayStore: Send + Sync {
    /// Record `jti` from `sender` for at least `ttl`; return
    /// [`JtiReplayError::already_used`] if the pair was already present.
    fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> impl Future<Output = Result<(), JtiReplayError>> + Send;

    /// Whether the store keeps what it is handed, so that a second
    /// presentation is refused. `true` unless overridden; a store that
    /// accepts everything ([`NoReplay`]) answers `false`, and a caller that
    /// depends on single use refuses to be built on it.
    fn records(&self) -> bool {
        true
    }
}

/// No-op replay store. Used when a [`JwtVerifier`] is built without
/// `with_replay_store`. Every call returns `Ok(())`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoReplay;

impl JtiReplayStore for NoReplay {
    async fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> Result<(), JtiReplayError> {
        tracing::trace!(
            target: "axess::factors::jwt",
            sender = %echo_jti(sender),
            jti = %echo_jti(jti),
            ttl_secs = ttl.as_secs(),
            "NoReplay: replay detection disabled, accepting jti",
        );
        Ok(())
    }

    fn records(&self) -> bool {
        false
    }
}

/// Registered JWT claims surfaced alongside the typed custom claim
/// payload `C`.
#[derive(Debug)]
pub struct VerifiedClaims<C> {
    /// `iss` claim: issuer.
    pub iss: Option<String>,
    /// `sub` claim: subject.
    pub sub: Option<String>,
    /// `aud` claim normalised to a vector (single-string aud → 1 element).
    pub aud: Option<Vec<String>>,
    /// `exp` claim: expiration (Unix seconds).
    pub exp: Option<i64>,
    /// `iat` claim: issued-at (Unix seconds).
    pub iat: Option<i64>,
    /// `nbf` claim: not-before (Unix seconds).
    pub nbf: Option<i64>,
    /// `jti` claim: unique JWT ID.
    pub jti: Option<String>,
    /// Custom claims deserialised into `C`.
    pub custom: C,
}

/// Fluent JWT verifier.
///
/// Construct with [`JwtVerifier::new`] from a shared `Arc<RwLock<JwkSet>>`
#[cfg_attr(
    feature = "oidc",
    doc = " (e.g. [`JwksCache::handle`](crate::oidc::JwksCache::handle),"
)]
#[cfg_attr(not(feature = "oidc"), doc = " (e.g. `JwksCache::handle`,")]
/// `oidc` feature) and refine with the
/// `with_*` setters. The replay-store type defaults to [`NoReplay`];
/// call [`with_replay_store`](Self::with_replay_store) to bind a concrete
/// store.
///
/// # Example
///
/// ```no_run
/// use axess_factors::jwt::policy::JwsPolicy;
/// use axess_factors::jwt::verifier::JwtVerifier;
/// use jsonwebtoken::Algorithm;
/// use jsonwebtoken::jwk::JwkSet;
/// use std::sync::{Arc, RwLock};
/// use std::time::Duration;
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// // Production wiring: pull the live JWKS from `JwksCache::handle()`.
/// // Below uses an empty set just to demonstrate construction.
/// let jwks: JwkSet = serde_json::from_value(serde_json::json!({ "keys": [] }))?;
/// let handle = Arc::new(RwLock::new(jwks));
///
/// let verifier = JwtVerifier::new(handle)
///     .with_issuer("https://idp.example.com")
///     .with_audience("my-svc")
///     .with_clock_skew(Duration::from_secs(30))
///     .require_nbf(true)
///     .with_policy(JwsPolicy::new([Algorithm::RS256, Algorithm::ES256])?);
///
/// let token = "eyJ...";
/// let claims = verifier.verify::<serde_json::Value>(token).await?;
/// # let _ = claims;
/// # Ok(())
/// # }
/// ```
pub struct JwtVerifier<R = NoReplay> {
    jwks: Arc<RwLock<JwkSet>>,
    policy: JwsPolicy,
    /// The pinned issuer and audience or the caller's choice to accept any
    /// (see [`allow_any_audience`](JwtVerifier::allow_any_audience) and
    /// [`allow_any_issuer`](JwtVerifier::allow_any_issuer)), the clock skew,
    /// and which time claims a token must carry. `exp` is one by default: a
    /// token that never expires is a credential with no end, and the replay
    /// store cannot bound it.
    rules: ValidationConfig,
    /// The JOSE `typ` a token must carry; `None` does not read it.
    expected_typ: Option<String>,
    /// The longest a token may stay valid; `None` bounds nothing but `exp`.
    max_lifetime: Option<Duration>,
    replay: Option<R>,
    /// Injected clock; drives `exp` / `nbf` validation and replay-store
    /// TTL computation. Defaults to [`SystemClock`]. Set a
    /// `MockClock`-backed `Arc<dyn Clock>` via `with_clock` for DST tests.
    clock: Arc<dyn Clock>,
}

impl JwtVerifier<NoReplay> {
    /// New verifier seeded from a shared JWKS handle. It verifies under
    /// [`JwsPolicy::default()`] (`RS*`, `PS*`, `ES256` and `ES384`, with RSA
    /// keys of at least 2048 bits) and with a clock skew of 60 s.
    pub fn new(jwks: Arc<RwLock<JwkSet>>) -> Self {
        Self {
            jwks,
            policy: JwsPolicy::default(),
            rules: ValidationConfig::new(),
            expected_typ: None,
            max_lifetime: None,
            replay: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// A verifier of access tokens: [`new`](Self::new) with the `typ` an
    /// access token carries, `at+jwt` (RFC 9068), required, so an ID token,
    /// a logout token or any other JWT the same key signs is not taken for
    /// one. A token typed `JWT`, or with no `typ`, is refused.
    ///
    /// ```
    /// use axess_factors::jwt::verifier::JwtVerifier;
    /// use jsonwebtoken::jwk::JwkSet;
    /// use std::sync::{Arc, RwLock};
    ///
    /// let verifier = JwtVerifier::access_token(Arc::new(RwLock::new(JwkSet { keys: vec![] })))
    ///     .with_issuer("https://idp.example.com")
    ///     .with_audience("example-api");
    /// assert_eq!(verifier.expected_typ(), Some("at+jwt"));
    /// ```
    pub fn access_token(jwks: Arc<RwLock<JwkSet>>) -> Self {
        Self::new(jwks).with_typ("at+jwt")
    }
}

impl<R> JwtVerifier<R> {
    /// Verify under `policy` in place of the default: its algorithms alone,
    /// and RSA keys of at least its floor.
    ///
    /// The default holds `RS*`, `PS*`, `ES256` and `ES384`. A deployment
    /// narrows it to what its issuer signs with
    /// ([`JwsPolicy::restrict_to`]), to the CNSA transition set
    /// ([`JwsPolicy::cnsa_transition`]), or names `EdDSA` for an issuer that
    /// signs with Ed25519 (`JwsPolicy::new([Algorithm::EdDSA])`). A policy
    /// never holds `HS256`, `HS384` or `HS512`: a JWKS is public, and a
    /// shared-secret key in it proves nothing about who signed.
    #[must_use]
    pub fn with_policy(mut self, policy: JwsPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The policy tokens verify under, set by
    /// [`with_policy`](Self::with_policy).
    pub fn policy(&self) -> &JwsPolicy {
        &self.policy
    }

    /// Pin the expected `iss` claim; mismatches are rejected.
    pub fn with_issuer(mut self, iss: impl Into<String>) -> Self {
        self.rules.issuer = Some(iss.into());
        self
    }

    /// Pin the expected `aud` claim; jsonwebtoken validates against it.
    pub fn with_audience(mut self, aud: impl Into<String>) -> Self {
        self.rules.audience = Some(aud.into());
        self
    }

    /// Record that accepting a token for any audience is intended.
    ///
    /// Without an audience pin ([`with_audience`](Self::with_audience)) a
    /// token minted for any other service of the same issuer would verify
    /// here, so `verify` refuses a verifier built with neither. This call
    /// states the decision, for the verifier whose issuer is the application's
    /// alone. It does not make
    #[cfg_attr(
        feature = "jwt-svid",
        doc = " [`JwtSvidResolver`](crate::jwt::svid::JwtSvidResolver)"
    )]
    #[cfg_attr(not(feature = "jwt-svid"), doc = " `JwtSvidResolver`")]
    /// (`jwt-svid` feature) accept the verifier: a JWT-SVID must be validated
    /// against an audience.
    #[must_use]
    pub fn allow_any_audience(mut self) -> Self {
        self.rules.allow_any_audience = true;
        self
    }

    /// Record that accepting a token from any issuer is intended.
    ///
    /// Without an issuer pin ([`with_issuer`](Self::with_issuer)) a token
    /// signed by any key in the set would verify whatever `iss` it carries,
    /// so `verify` refuses a verifier built with none. This call states the
    /// decision, for a key set that belongs to the application alone. The
    /// resolvers that turn a JWT into a workload identity still require a
    /// pinned issuer, with one exception: `JwtSvidResolver` takes this
    /// waiver, because a JWT-SVID need not carry `iss` and its signer is
    /// named by the key set of the trust domain in its `sub`.
    #[must_use]
    pub fn allow_any_issuer(mut self) -> Self {
        self.rules.allow_any_issuer = true;
        self
    }

    /// Whether an `iss` is pinned.
    pub fn has_issuer(&self) -> bool {
        self.rules.issuer.is_some()
    }

    /// Whether accepting any issuer was stated by name, with
    /// [`allow_any_issuer`](Self::allow_any_issuer).
    pub fn allows_any_issuer(&self) -> bool {
        self.rules.allow_any_issuer
    }

    /// Whether an `aud` is pinned.
    pub fn has_audience(&self) -> bool {
        self.rules.audience.is_some()
    }

    /// The clock-skew tolerance applied to `exp` and `nbf` (default 60 s).
    pub fn clock_skew(&self) -> Duration {
        self.rules.leeway
    }

    /// The JOSE `typ` a token must carry, set by [`with_typ`](Self::with_typ);
    /// `None` when the header is not read.
    pub fn expected_typ(&self) -> Option<&str> {
        self.expected_typ.as_deref()
    }

    /// Override the clock-skew tolerance applied to `exp` and `nbf`.
    ///
    /// The tolerance is a whole number of seconds, as `exp` and `nbf` are,
    /// and is bounded at [`MAX_LEEWAY`](super::validation::MAX_LEEWAY): a
    /// verifier whose skew has a fraction of a second or is above the bound
    /// refuses every token with [`JwtError::VerificationFailed`] naming the
    /// leeway, since a fraction would be dropped and a skew that large keeps
    /// an expired token valid for as long as it says.
    pub fn with_clock_skew(mut self, skew: Duration) -> Self {
        self.rules.leeway = skew;
        self
    }

    /// Require the `nbf` claim to be present.
    pub fn require_nbf(mut self, required: bool) -> Self {
        self.rules.require_nbf = required;
        self
    }

    /// Require the `exp` claim (the default). Only a caller with another
    /// bound on a token's life turns this off; a token without `exp` is
    /// otherwise valid forever and replayable without limit.
    pub fn require_exp(mut self, required: bool) -> Self {
        self.rules.require_exp = required;
        self
    }

    /// Require the token's JOSE `typ` header to be `typ`, compared without
    /// regard to case and with a leading `application/` dropped (RFC 7515
    /// section 4.1.9). A token with no `typ`, or another one, is refused.
    ///
    /// Off by default: without this call the header type is not read, so an
    /// ID token, a logout token and a DPoP proof signed by the same key
    /// verify here as whatever the caller expects, as long as `iss` and
    /// `aud` match. Set it wherever one key signs more than one kind of
    /// token (RFC 8725 section 3.11). The values: `at+jwt` for an access
    /// token (RFC 9068), `logout+jwt` for a logout token, `dpop+jwt` for a
    /// DPoP proof (RFC 9449), `oauth-authz-req+jwt` for a signed
    /// authorization request (RFC 9101; FAPI 2.0 message signing requires
    /// it) and `token-introspection+jwt` for a signed introspection
    /// response (RFC 9701).
    #[must_use]
    pub fn with_typ(mut self, typ: impl Into<String>) -> Self {
        self.expected_typ = Some(typ.into());
        self
    }

    /// Refuse a token that stays valid for longer than `lifetime`: one whose
    /// `exp` lies more than `lifetime` after now, or more than `lifetime`
    /// after its `iat` when it carries one. A token without `exp` is refused
    /// too, whatever [`require_exp`](Self::require_exp) says, since it never
    /// ends. Counted in whole seconds, as `exp` and `iat` are.
    ///
    /// With a replay store this bounds how long a `jti` is kept: a record
    /// lasts until the token's `exp` and the clock skew have passed, so no
    /// record outlives `lifetime` and the skew, and a store sized for tokens
    /// of this lifetime is never asked to hold one longer.
    #[must_use]
    pub fn with_max_lifetime(mut self, lifetime: Duration) -> Self {
        self.max_lifetime = Some(lifetime);
        self
    }

    /// The longest a token may stay valid, set by
    /// [`with_max_lifetime`](Self::with_max_lifetime); `None` when only `exp`
    /// bounds it.
    pub fn max_lifetime(&self) -> Option<Duration> {
        self.max_lifetime
    }

    /// Attach a replay store. Tokens verified by the resulting verifier
    /// must carry a `jti` claim; if the store reports it already used
    /// the verification fails. Replaces any previously configured store.
    pub fn with_replay_store<R2: JtiReplayStore>(self, store: R2) -> JwtVerifier<R2> {
        JwtVerifier {
            jwks: self.jwks,
            policy: self.policy,
            rules: self.rules,
            expected_typ: self.expected_typ,
            max_lifetime: self.max_lifetime,
            replay: Some(store),
            clock: self.clock,
        }
    }

    /// Inject a clock for DST tests. Defaults to
    /// [`SystemClock`]; pass a `MockClock`-backed handle to drive
    /// `exp` / `nbf` validation and replay-store TTL computation
    /// deterministically.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl<R: JtiReplayStore> JwtVerifier<R> {
    /// Verify `token` and deserialise the custom claims into `C`.
    ///
    /// Returns [`VerifiedClaims<C>`] on success. Failures map to
    /// [`JwtError`]: a `jti` seen before is
    /// [`JwtError::VerificationFailed`], as a bad signature is, and a replay
    /// store that did not answer or has no room for the issuer is
    /// [`JwtError::ReplayStore`]. A token without a `kid` header is
    /// [`JwtError::MissingKid`].
    pub async fn verify<C: DeserializeOwned>(
        &self,
        token: &str,
    ) -> Result<VerifiedClaims<C>, JwtError> {
        self.verify_with(token, KeyChoice::ByKid, &self.policy)
            .await
    }

    /// As [`verify`](Self::verify), for the JWT-SVID resolver alone: only an
    /// algorithm both this verifier's policy and `algorithms` hold is
    /// accepted, under the policy's RSA floor, and a token without a `kid`
    /// is verified against each key of the set ([`KeyChoice::EachKey`])
    /// instead of refused. A `typ` other than `JWT` or `JOSE` is refused
    /// (JWT-SVID section 2.3). Crate-private, so no other path verifies a token
    /// that names no key.
    #[cfg(feature = "jwt-svid")]
    pub(crate) async fn verify_for_svid<C: DeserializeOwned>(
        &self,
        token: &str,
        algorithms: &[Algorithm],
    ) -> Result<VerifiedClaims<C>, JwtError> {
        let policy = self
            .policy
            .restrict_to(algorithms.iter().copied())
            .map_err(|_| {
                JwtError::VerificationFailed(format!(
                    "the verifier's policy ({}) holds none of the algorithms this token \
                     kind may carry",
                    self.policy
                ))
            })?;
        super::validation::check_length(token)?;
        // Before the token is verified, which spends its `jti`: one of another
        // kind is still to be used by whoever it is for.
        let typ = jsonwebtoken::decode_header(token)
            .map_err(|e| JwtError::InvalidHeader(crate::remote_text::error_text(&e)))?
            .typ;
        if typ.is_some_and(|typ| {
            !typ.eq_ignore_ascii_case("JWT") && !typ.eq_ignore_ascii_case("JOSE")
        }) {
            return Err(JwtError::VerificationFailed(
                "the token is of another kind: a JWT-SVID's `typ` is JWT or JOSE when it has one"
                    .to_string(),
            ));
        }
        self.verify_with(token, KeyChoice::EachKey, &policy).await
    }

    /// The body of [`verify`](Self::verify): the key picked as `choice`
    /// says, under `policy`.
    async fn verify_with<C: DeserializeOwned>(
        &self,
        token: &str,
        choice: KeyChoice,
        policy: &JwsPolicy,
    ) -> Result<VerifiedClaims<C>, JwtError> {
        if self.rules.audience.is_none() && !self.rules.allow_any_audience {
            return Err(JwtError::VerificationFailed(
                "no audience is pinned: a token minted for any other service of the same \
                 issuer would verify. Call with_audience, or allow_any_audience to state \
                 that accepting any audience is intended"
                    .to_string(),
            ));
        }
        if self.rules.issuer.is_none() && !self.rules.allow_any_issuer {
            return Err(JwtError::VerificationFailed(
                "no issuer is pinned: a token signed by any key in the set would verify. \
                 Call with_issuer, or allow_any_issuer to state that accepting any issuer \
                 is intended"
                    .to_string(),
            ));
        }
        let raw = {
            // Hold the read lock only across the synchronous decode;
            // never across `.await`.
            let guard = self
                .jwks
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            verify_jwt_choosing(
                token,
                &guard,
                &self.rules,
                policy,
                &*self.clock,
                self.expected_typ.as_deref(),
                choice,
            )?
        };

        let iss = raw.get("iss").and_then(|v| v.as_str()).map(String::from);
        let sub = raw.get("sub").and_then(|v| v.as_str()).map(String::from);
        let aud = match raw.get("aud") {
            Some(serde_json::Value::String(s)) => Some(vec![s.clone()]),
            Some(serde_json::Value::Array(arr)) => Some(
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect(),
            ),
            _ => None,
        };
        let exp = raw.get("exp").and_then(|v| v.as_i64());
        let iat = raw.get("iat").and_then(|v| v.as_i64());
        let nbf = raw.get("nbf").and_then(|v| v.as_i64());
        let jti = raw.get("jti").and_then(|v| v.as_str()).map(String::from);

        self.check_lifetime(exp, iat)?;
        // With a replay store, read once before the `jti` is recorded: a
        // token the caller cannot use is not used up. What is read then is
        // dropped, so that the claims are not held across the store's answer
        // and need not be `Send`.
        let unreadable = |e: &serde_json::Error| {
            JwtError::VerificationFailed(format!(
                "deserialise custom claims: {}",
                crate::remote_text::parse_error(e)
            ))
        };
        if self.replay.is_some() {
            C::deserialize(&raw).map(drop).map_err(|e| unreadable(&e))?;
        }
        self.record_jti(iss.as_deref(), jti.as_deref(), exp).await?;
        let custom: C = serde_json::from_value(raw).map_err(|e| unreadable(&e))?;

        Ok(VerifiedClaims {
            iss,
            sub,
            aud,
            exp,
            iat,
            nbf,
            jti,
            custom,
        })
    }
}

impl<R: JtiReplayStore> JwtVerifier<R> {
    /// Refuse a token valid for longer than the verifier's longest
    /// lifetime, when it has one: an `exp` further than it after now or
    /// after `iat`, or no `exp`.
    fn check_lifetime(&self, exp: Option<i64>, iat: Option<i64>) -> Result<(), JwtError> {
        let Some(lifetime) = self.max_lifetime else {
            return Ok(());
        };
        let longest = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
        let now = self.clock.now().unix_seconds();
        let within = |from: i64| {
            exp.and_then(|exp| exp.checked_sub(from))
                .is_some_and(|left| left <= longest)
        };
        if within(now) && iat.is_none_or(within) {
            return Ok(());
        }
        Err(JwtError::VerificationFailed(format!(
            "the token stays valid for longer than the verifier's maximum lifetime of {longest} s, \
             or has no `exp`"
        )))
    }

    /// Record the token's `jti` in the replay store, when there is one,
    /// with the issuer as its sender, for as long as the token is accepted.
    async fn record_jti(
        &self,
        iss: Option<&str>,
        jti: Option<&str>,
        exp: Option<i64>,
    ) -> Result<(), JwtError> {
        let Some(store) = &self.replay else {
            return Ok(());
        };
        let jti = jti.ok_or_else(|| {
            JwtError::VerificationFailed(
                "replay store configured but token has no `jti` claim".into(),
            )
        })?;
        let ttl = compute_replay_ttl(exp, self.rules.leeway, &*self.clock);
        store
            .check_and_record(&replay_sender(iss), jti, ttl)
            .await
            // The store's text may quote the key it was handed, which is the
            // token's: escaped and cut as every other remote text.
            .map_err(|e| {
                let text = crate::remote_text::error_text(&e);
                match e {
                    JtiReplayError::AlreadyUsed(_) => {
                        JwtError::VerificationFailed(format!("jti replay: {text}"))
                    }
                    // The sender here is the issuer, whose share all its
                    // tokens fill: no fault of the one that finds it full.
                    JtiReplayError::SenderFull | JtiReplayError::Backend(_) => {
                        JwtError::ReplayStore(text)
                    }
                }
            })
    }
}

/// How long a token with no `exp` is held in the replay store. Reachable
/// only when a caller turned `require_exp` off, since the verifier refuses
/// such a token by default: a credential with no end cannot be bounded, so
/// its `jti` is remembered for a day rather than forgotten at once.
const REPLAY_TTL_WITHOUT_EXP: Duration = Duration::from_secs(24 * 60 * 60);

/// The sender a token's `jti` is recorded under: its issuer, so two issuers
/// that pick the same `jti` and share one store do not block each other, and
/// a store that bounds each sender's share bounds each issuer's. The issuer
/// is length-prefixed, so joined with any `jti` no two pairs collide.
fn replay_sender(iss: Option<&str>) -> String {
    let iss = iss.unwrap_or("");
    format!("{}:{iss}", iss.len())
}

/// Compute the TTL for a replay store entry: time until the token stops
/// being accepted, which is `exp` PLUS the clock-skew leeway (the verifier
/// accepts a token until `exp + skew`), floored at zero. A TTL of `exp -
/// now` alone would forget a token's `jti` while the verifier still took
/// the token, so a replay inside the leeway window would pass.
///
/// `now` is sourced from the injected
/// [`Clock`](axess_clock::Clock) rather than a direct
/// `SystemTime::now()` call, so DST tests can drive the TTL
/// calculation deterministically.
fn compute_replay_ttl(exp: Option<i64>, skew: Duration, clock: &dyn Clock) -> Duration {
    let Some(exp) = exp else {
        return REPLAY_TTL_WITHOUT_EXP;
    };
    let now = clock.now().unix_seconds();
    let skew = i64::try_from(skew.as_secs()).unwrap_or(i64::MAX);
    // `+ 1`: in the last accepted second (exp + skew == now) the token is
    // still accepted, so it must be remembered for that second too.
    let secs = exp
        .saturating_add(skew)
        .saturating_sub(now)
        .saturating_add(1)
        .max(0) as u64;
    Duration::from_secs(secs)
}

#[cfg(test)]
mod bounds_tests;
#[cfg(test)]
mod remote_text_tests;
#[cfg(test)]
mod tests;

/// Whether `verifier` pins both `iss` and `aud`, which every resolver that
/// turns a JWT into a workload identity requires. Logs the refusal under the
/// resolver's name, so an operator sees which one rejected its verifier.
pub(crate) fn verifier_is_pinned<R: JtiReplayStore>(verifier: &JwtVerifier<R>, who: &str) -> bool {
    if verifier.has_audience() && verifier.has_issuer() {
        return true;
    }
    tracing::error!(
        has_issuer = verifier.has_issuer(),
        has_audience = verifier.has_audience(),
        "{who}: the verifier must pin both `iss` and `aud`; refusing"
    );
    false
}
