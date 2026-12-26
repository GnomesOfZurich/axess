//! OIDC Back-Channel Logout 1.0.
//!
//! When a user logs out at the IdP, the IdP sends a POST request containing a
//! `logout_token` JWT to the application's back-channel logout endpoint. This
//! module validates the token and invalidates the corresponding session(s) in
//! the [`SessionRegistry`](crate::session::store::SessionRegistry).
//!
//! # Security
//!
//! **Rate limiting is required.** This endpoint accepts POST requests from IdPs
//! and must be protected against abuse. Gate the route with a [`RateLimiter`]
//! (e.g. 10 requests per minute per client address) or place it behind a reverse proxy with
//! rate limiting enabled.
//!
//! Every request is answered before it is authenticated: it reads the issuer
//! out of the unverified token, and with tenant providers each request that
//! names a configured issuer costs a read of the tenant source and may rebuild
//! or revalidate the providers it returns (discovery included) before any
//! signature is checked. The handler remembers an issuer the source has no
//! provider for for 30 seconds
//! ([`with_unknown_issuer_memory`](BackChannelLogoutHandler::with_unknown_issuer_memory)),
//! which bounds the cost of a loop of made-up issuers; it cannot bound a loop
//! that names a real one. Key the rate limit on the client address, as for the
//! front-channel route, and keep the limit low: an IdP sends a few tokens a
//! minute.
//!
//! [`RateLimiter`]: crate::middleware::ratelimit::RateLimiter
//!
//! # Setup
//!
//! ```
//! use axess_core::SessionRegistryAdapter;
//! use axess_core::federation::backchannel_logout::BackChannelLogoutHandler;
//! use axum::{Router, routing::post};
//! use std::sync::Arc;
//!
//! # #[cfg(not(feature = "testing"))]
//! # fn main() {}
//! # #[cfg(feature = "testing")]
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # use axess_core::{InMemoryBackend, MemorySessionRegistry, authn::AuthnService};
//! # use axess_factors::oauth::MockOAuthProvider;
//! # use axum::{body::Body, http::{Request, StatusCode}};
//! # use tower::ServiceExt;
//! # let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
//! # let registry = MemorySessionRegistry::new();
//! # let idp = MockOAuthProvider::new("sso").with_clock(clock.clone());
//! # let token = idp.mock_logout_token(Some("idp-alice"), None);
//! # let authn = AuthnService::builder_from_backend(InMemoryBackend::new())
//! #     .with_registry(registry.clone())
//! #     .with_oauth_provider(idp)
//! #     .build();
//! // Follows the providers the service holds, a reloaded one included.
//! let handler = BackChannelLogoutHandler::for_live_providers(
//!     authn.live_oauth_providers(),               // the providers of `authn`
//!     Arc::new(SessionRegistryAdapter(registry)), // the registry of `authn`
//!     authn.sid_map(),                            // the map a login fills
//!     clock,                                      // `Arc<dyn Clock>`
//! )
//! .with_audit(authn.backchannel_logout_audit());
//!
//! let app: Router = Router::new()
//!     .route(
//!         "/auth/backchannel-logout",
//!         post(BackChannelLogoutHandler::handle_backchannel_logout),
//!     )
//!     .with_state(handler);
//! # let send = async |token: &str| {
//! #     let request = Request::post("/auth/backchannel-logout")
//! #         .header("content-type", "application/x-www-form-urlencoded")
//! #         .body(Body::from(format!("logout_token={token}")));
//! #     app.clone().oneshot(request.map_err(axum::Error::new)?).await.map_err(axum::Error::new)
//! # };
//! # assert_eq!(send(&token).await?.status(), StatusCode::OK);
//! # assert_eq!(send(&token).await?.status(), StatusCode::BAD_REQUEST, "a replay");
//! # Ok(())
//! # }
//! ```
//!
//! [`for_tenants`](BackChannelLogoutHandler::for_tenants) shows a token end a
//! session.
//!
//! # Tenant providers
//!
//! A product where each tenant brings its own IdP builds the handler with
//! [`BackChannelLogoutHandler::with_tenant_providers`] (or
//! [`for_tenants`](BackChannelLogoutHandler::for_tenants) when every provider
//! is a tenant's). A token carries only an issuer, so the handler asks the
//! source for every tenant provider of that issuer, and the one whose client
//! id the token's `aud` names verifies it. When two tenants' providers have
//! that issuer and client id the token cannot be attributed to one of them,
//! and the handler refuses it with [`LogoutProviderError::Ambiguous`] instead
//! of choosing. The global registration is the operator's and wins: a tenant
//! provider with its issuer and client id is ignored (and logged), never a
//! reason to refuse the token. The tenant directory refuses to register such a
//! provider in the first place.
//! A tenant's provider that cannot be built (its credential does not open,
//! its discovery fails) does not stop the other tenants of its issuer: a
//! token addressed to it alone is refused as retryable
//! ([`LogoutProviderError::Unavailable`], answered `503`), and one whose
//! client id it shares with another provider is still ambiguous.
//!
//! # Token validation
//!
//! The handler validates the logout token's structure and claims:
//! - `iss` must match a registered provider's issuer
//! - `aud` must contain the provider's client ID
//! - `iat` must be recent (within 5 minutes)
//! - `events` must contain the back-channel logout event URI
//! - At least one of `sub` or `sid` must be present
//! - `jti` must be present, and is single-use within the `iat` window
//! - A token with a `sid` ends the session that `sid` maps to, and the older
//!   logins of that `sid` its `sub` has on record; the other sessions of its
//!   `sub` are ended only when the token has no `sid`, or the `sid` maps to no
//!   session (OIDC Back-Channel Logout 1.0 §2.4). A `sid` on record for
//!   another tenant ends the subject's logins that carried it or do not say
//!   which they carried
//! - A `sub` only ends the sessions that the same issuer established
//! - Several providers may share an issuer: the one whose client id the
//!   token's `aud` names verifies it. The `sid` map and the `jti` log are
//!   keyed by issuer, not by client: a `sid` names the session at the IdP,
//!   which is the same session whichever of its clients the token is
//!   addressed to, so a logout for one client ends the local session that
//!   IdP session established in this process whichever client logged it in
//!   (the IdP session is over for both); and a `jti` is unique per issuer,
//!   so a repeat under another client id is the same token again. See the
//!   [`sid_map`](super::sid_map) docs for the key
//! - The `typ` header, when present, must be a logout token's: `logout+jwt`
//!   (OIDC Back-Channel Logout 1.0 section 2.4 recommends explicit typing)
//!   or the `JWT` and `Logout` spellings IdPs in the field send; a token
//!   typed as another kind the same key signs (`dpop+jwt`, `at+jwt`,
//!   `id_token+jwt`) is refused. A missing `typ` is accepted, because the
//!   spec makes the type a SHOULD and IdPs omit it; the `events` and `nonce`
//!   rules above still tell a logout token from an ID token. An IdP known
//!   to send the explicit type is held to it with
//!   `OAuthProviderBuilder::with_required_logout_typ`, which refuses an
//!   untyped token too
//! - A log line carries at most a short escaped prefix of the issuer, `sub`
//!   or `sid`, since all three arrive unauthenticated
//!
//! **Signature verification:** `OAuthProviderConfig` fetches and caches the
//! IdP's JWKS keys at discovery time, and `verify_logout_jwt` validates the
//! JWT signature before processing claims. `MockOAuthProvider` skips signature
//! verification for unsigned test tokens.

mod audit;

pub use audit::{IdpSessionEnded, LogoutAudit};

use super::log_field::loggable;
use super::oauth_tenant::TenantOAuthProviders;
use super::replay_log::{LogoutReplayLog, Recorded};
use super::sid_store::SidStore;
use crate::authn::ids::{TenantId, UserId};
use crate::federation::oauth::LiveOAuthProviders;
use crate::metrics::SessionMetrics;
use crate::session::id::SessionKey;
use crate::session::store::SessionRevoker;
use axess_clock::Clock;
use axess_factors::oauth::OAuthProvider;
use axess_factors::oidc::logout_token::{aud_contains, azp_satisfied};
use axum::extract::{Form, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use global::GlobalProviders;
use serde::Deserialize;
use std::sync::Arc;

// ── Handler ──────────────────────────────────────────────────────────────────

/// Axum handler for OIDC Back-Channel Logout.
///
/// Mount as an Axum route at e.g. `/auth/backchannel-logout`. The handler
/// accepts `POST` requests with `Content-Type: application/x-www-form-urlencoded`
/// containing a `logout_token` field.
///
/// Construct with [`BackChannelLogoutHandler::for_live_providers`], which
/// follows the providers of the service, or with
/// [`BackChannelLogoutHandler::new`], which returns `None` unless at least one
/// provider advertises both an issuer and a client id.
#[derive(Clone)]
pub struct BackChannelLogoutHandler {
    /// The global providers a token is matched to.
    global: GlobalProviders,
    /// Session registry for invalidating sessions.
    registry: Arc<dyn SessionRevoker>,
    /// OIDC `(issuer, sid)` → local session mapping for `sid`-based logout,
    /// and the `(issuer, user)` index behind `sub`-based logout.
    sid_map: Arc<dyn SidStore>,
    /// Replay cache for `(issuer, jti)` pairs of recently-seen logout tokens.
    /// Within the `iat` acceptance window an attacker who captures one valid
    /// logout token must not be able to re-fire it; without this cache the
    /// 5-minute window allowed silent replay against the same `sub`/`sid`.
    /// Bounded to `JTI_CACHE_MAX` live entries per issuer, with TTL-based
    /// eviction, so one IdP's traffic cannot get another IdP's logouts
    /// refused.
    /// The log the handler records `jti`s in: an in-process one unless replaced
    /// by [`with_replay_log`](Self::with_replay_log) with one the instances
    /// share.
    replay: Arc<dyn LogoutReplayLog>,
    /// Told when a verified token ends no session.
    metrics: Option<Arc<dyn SessionMetrics>>,
    /// Issuers the tenant source recently had no provider for, so a loop of
    /// requests naming one costs one source read per interval.
    unknown_issuers: Arc<unknown_issuers::UnknownIssuers>,
    /// Injected clock for the IAT-window check and the JTI replay window.
    /// Production wires `SystemClock`; tests inject `MockClock` so the
    /// 5-minute acceptance window can be exercised deterministically.
    clock: Arc<dyn Clock>,
    /// Told about each session the handler ends, once per session.
    audit: Option<Arc<dyn LogoutAudit>>,
    /// Per-tenant providers, searched by issuer next to the global ones.
    tenants: Option<Arc<dyn TenantOAuthProviders>>,
}

/// What [`ActingOn::finish`] means to do with the pair.
#[derive(Clone, Copy)]
enum Outcome {
    /// The token was acted on: the pair stays, spent, so a resend is a replay.
    Settle,
    /// The action failed: the pair is forgotten, so a resend is acted on.
    Forget,
}

/// The pair of a token being acted on. [`finish`](Self::finish) settles it as
/// spent, or forgets it when the action failed. Dropped without finishing (the
/// request was cancelled, or the log did not take the outcome), it repeats the
/// chosen outcome once, on a task of its own: forgetting the pair while the
/// token was still being acted on, so the resend is acted on; settling it once
/// `finish` chose to, so a cancellation after the log committed cannot undo
/// the settle and reopen the token.
struct ActingOn {
    log: Arc<dyn LogoutReplayLog>,
    issuer: String,
    jti: String,
    /// `Some` from the moment `finish` chose, before the log is asked.
    outcome: Option<Outcome>,
    done: bool,
}

impl ActingOn {
    async fn finish(mut self, acted: bool) {
        // The outcome is recorded before the await it guards and `done`
        // after it: a request cancelled while the log is taking the outcome
        // has `Drop` repeat that same outcome, never the other one.
        let outcome = if acted {
            Outcome::Settle
        } else {
            Outcome::Forget
        };
        self.outcome = Some(outcome);
        let result = match outcome {
            Outcome::Settle => self.log.settle(&self.issuer, &self.jti).await,
            Outcome::Forget => self.log.forget(&self.issuer, &self.jti).await,
        };
        // An outcome the log did not take is given to it once more, by `Drop`
        // on a task of its own: a settle that is lost would leave the pair in
        // flight, a mark a shared log drops before the token goes stale.
        self.done = result.is_ok();
        if let Err(e) = result {
            tracing::warn!(
                iss = %loggable(&self.issuer),
                error = %e,
                "back-channel logout: the replay log did not take the outcome of a token"
            );
        }
    }
}

impl Drop for ActingOn {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let (log, issuer, jti) = (
            Arc::clone(&self.log),
            std::mem::take(&mut self.issuer),
            std::mem::take(&mut self.jti),
        );
        let outcome = self.outcome.unwrap_or(Outcome::Forget);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = match outcome {
                    Outcome::Settle => log.settle(&issuer, &jti).await,
                    Outcome::Forget => log.forget(&issuer, &jti).await,
                };
            });
        }
    }
}

/// Whether the unverified payload of a logout token is addressed to
/// `client_id`: its `aud` names the client and its `azp`, when it has one,
/// is the client. A token for two clients of one issuer names the one it is
/// for in `azp`, so the lookup must not stop at the first client in `aud`.
fn addressed_to(unverified: &serde_json::Value, client_id: &str) -> bool {
    aud_contains(unverified, client_id) && azp_satisfied(unverified, client_id)
}

/// The negative cache a handler starts with.
fn default_unknown_issuers() -> Arc<unknown_issuers::UnknownIssuers> {
    Arc::new(unknown_issuers::UnknownIssuers::new(
        std::time::Duration::from_secs(unknown_issuers::DEFAULT_TTL_SECS),
    ))
}

/// Maximum live entries the `jti` replay cache keeps per issuer. Sized so
/// that at the IAT acceptance window (300 s) and a per-second logout rate
/// well above any legitimate IdP traffic, the cache cannot itself become a
/// memory-DoS vector: the handler holds at most this many entries for each
/// issuer that sent a verified token within the replay window, since only a
/// verified token reaches the cache and an issuer's entries leave with it.
const JTI_CACHE_MAX: usize = 16 * 1024;

pub use super::sid_map::{SidEntry, SidKey, SidMap};

/// Provider entry for logout token validation: holds both metadata and the
/// provider itself for JWT signature verification.
#[derive(Clone)]
struct ProviderEntry {
    /// The provider's client ID (must appear in `aud`).
    client_id: String,
    /// Provider name for logging.
    name: Arc<str>,
    /// The full provider for `verify_logout_jwt`.
    provider: Arc<dyn OAuthProvider>,
    /// The tenant the provider belongs to; `None` for a global one.
    tenant: Option<TenantId>,
}

/// Form body for the back-channel logout endpoint.
#[derive(Deserialize)]
pub struct LogoutParams {
    /// The logout token JWT sent by the IdP.
    pub logout_token: String,
}

/// Parsed and validated claims from a back-channel logout token.
#[derive(Debug)]
pub struct LogoutTokenClaims {
    /// OIDC subject (user ID). Present unless only `sid` was provided.
    pub sub: Option<String>,
    /// OIDC session ID. Present unless only `sub` was provided.
    pub sid: Option<String>,
    /// Issuer that sent the logout token.
    pub iss: String,
    /// Token `jti` claim (always present on a validated token). Used by the handler to detect
    /// replay of the same logout token within the IAT window.
    pub jti: Option<String>,
    /// The tenant whose provider verified the token; `None` for a global
    /// provider. The sessions the token ends belong to this tenant.
    pub tenant: Option<TenantId>,
}

impl BackChannelLogoutHandler {
    /// Create a new handler from a set of OAuth providers, and a session
    /// registry.
    ///
    /// The handler keeps the providers it is given. A service that reloads
    /// its providers builds its handler with
    /// [`for_live_providers`](Self::for_live_providers), or the tokens of a
    /// provider installed later are refused.
    ///
    /// `clock` judges a token's five-minute `iat` window and the replay log:
    /// `Arc::new(SystemClock)`, or a `MockClock` in a test.
    pub fn new(
        providers: &[Arc<dyn OAuthProvider>],
        registry: Arc<dyn SessionRevoker>,
        sid_map: SidMap,
        clock: Arc<dyn Clock>,
    ) -> Option<Self> {
        let global = GlobalProviders::fixed(providers)?;
        Some(Self::over(global, registry, sid_map, clock))
    }

    /// A handler whose global providers are the ones the service holds when a
    /// token arrives, so a provider a reload or a
    /// [`ProviderSource`](crate::authn::service::ProviderSource) installs,
    /// replaces or removes is followed without building the handler again.
    /// Pass
    /// [`AuthnService::live_oauth_providers`](crate::authn::service::AuthnService::live_oauth_providers).
    ///
    /// A token of a provider that has been removed, or that moved to another
    /// issuer, is refused from then on, and ends no session. Unlike
    /// [`new`](Self::new), this builds a handler for a service that has no
    /// provider yet.
    pub fn for_live_providers(
        providers: LiveOAuthProviders,
        registry: Arc<dyn SessionRevoker>,
        sid_map: SidMap,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::over(GlobalProviders::Live(providers), registry, sid_map, clock)
    }

    /// A handler over `global` with every setting at its default.
    fn over(
        global: GlobalProviders,
        registry: Arc<dyn SessionRevoker>,
        sid_map: SidMap,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            global,
            registry,
            sid_map: Arc::new(sid_map),
            replay: Arc::new(jti_log::JtiLog::new(JTI_CACHE_MAX)),
            metrics: None,
            unknown_issuers: default_unknown_issuers(),
            clock,
            audit: None,
            tenants: None,
        }
    }

    /// A handler whose providers are all tenants', from `source`.
    ///
    /// [`new`](Self::new) returns `None` without a global provider that
    /// advertises an issuer and a client id; an adopter whose every provider
    /// is a tenant's has none, and builds the handler here instead. Add the
    /// global providers too with [`new`](Self::new) and
    /// [`with_tenant_providers`](Self::with_tenant_providers).
    ///
    #[doc = include_str!("backchannel_logout/for_tenants.md")]
    pub fn for_tenants(
        source: Arc<dyn TenantOAuthProviders>,
        registry: Arc<dyn SessionRevoker>,
        sid_map: SidMap,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::over(GlobalProviders::none(), registry, sid_map, clock).with_tenant_providers(source)
    }

    /// Also verify tokens from the issuers of tenants' providers, found in
    /// `source` (pass
    /// [`AuthnService::tenant_oauth_providers`](crate::authn::service::AuthnService::tenant_oauth_providers)).
    /// The source is asked on every token whose issuer the global providers
    /// do not settle.
    #[must_use]
    pub fn with_tenant_providers(mut self, source: Arc<dyn TenantOAuthProviders>) -> Self {
        self.tenants = Some(source);
        self
    }

    /// Remember an issuer the tenant source has no provider for, for `ttl`
    /// (default 30 seconds), so an anonymous loop of tokens naming made-up
    /// issuers costs one source read per interval and not one per request.
    /// `Duration::ZERO` remembers nothing. A provider added through
    /// `LiveTenantOAuthProviders` or `StoredTenantOAuthProviders` is found at
    /// once (they change the source's
    /// [`generation`](TenantOAuthProviders::generation), which voids a remembered
    /// miss); a source that does not implement it, or a store another process
    /// writes, is found once the interval has passed.
    #[must_use]
    pub fn with_unknown_issuer_memory(mut self, ttl: std::time::Duration) -> Self {
        self.unknown_issuers = Arc::new(unknown_issuers::UnknownIssuers::new(ttl));
        self
    }

    /// Read the `sid` mappings and subject records from `store` instead of
    /// the [`SidMap`] the constructor took, so a token that reaches this
    /// instance finds the session another instance established. Pass
    /// [`AuthnService::sid_store`](crate::authn::service::AuthnService::sid_store),
    /// the store the login path writes to.
    #[must_use]
    pub fn with_sid_store(mut self, store: Arc<dyn SidStore>) -> Self {
        self.sid_map = store;
        self
    }

    /// Record the `jti`s of the logout tokens in `log` instead of in this
    /// process, so a token cannot be replayed to another instance inside the
    /// `iat` window and the record survives a restart. `ValkeyReplayLog`
    /// (feature `valkey`) is the shared one. If the log fails, the token is
    /// answered with a retryable `503` and acted on when the IdP resends it.
    #[must_use]
    pub fn with_replay_log(mut self, log: Arc<dyn LogoutReplayLog>) -> Self {
        self.replay = log;
        self
    }

    /// Count, through `metrics`, the logout tokens that verified but ended no
    /// session ([`SessionMetrics::back_channel_logout_unmatched`]). The IdP
    /// is answered `200` either way, as OpenID Connect Back-Channel Logout
    /// 1.0 has it; the count is how an operator sees the rate. A rate that
    /// does not fall is instances that do not share a `sid` store.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<dyn SessionMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Report every session this handler ends to `audit`.
    ///
    /// Without it an IdP-initiated logout leaves no audit row: the sessions
    /// end in the registry and nothing else hears of it. Pass
    /// [`AuthnService::backchannel_logout_audit`](crate::authn::service::AuthnService::backchannel_logout_audit)
    /// for the `SessionInvalidated` rows the rest of the audit trail uses.
    #[must_use]
    pub fn with_audit(mut self, audit: Arc<dyn LogoutAudit>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Tell the audit hook, if any, that a session ended. A failure is
    /// logged: the session is already gone and the token already spent.
    async fn report_ended(&self, iss: &str, user_id: &UserId, session_id: &SessionKey) {
        let Some(audit) = &self.audit else {
            return;
        };
        let ended = IdpSessionEnded {
            iss: iss.to_string(),
            user_id: *user_id,
            session_key: *session_id,
        };
        if let Err(e) = audit.session_ended(&ended).await {
            tracing::error!(
                iss = %loggable(iss),
                error = %e,
                "back-channel logout: the audit write failed; the session is ended"
            );
        }
    }

    /// POST /auth/backchannel-logout
    ///
    /// Content-Type: application/x-www-form-urlencoded
    /// Body: `logout_token=<JWT>`
    ///
    /// Returns 200 on success, 400 on invalid token, and 503 when the endpoint
    /// cannot say or cannot finish, so that the IdP sends the token again: when
    /// the key that signed it is not known, also right after the key set was
    /// fetched; when the providers of a tenant could not be read; when the
    /// replay log is full or fails, or the same token is being handled; when the
    /// `sid` store cannot be read or take the note of the logout; and when the
    /// session registry could not end a session the token names (the token is
    /// then left unspent, its mappings stay, and the IdP's retry ends what is
    /// left). Every answer carries
    /// `Cache-Control: no-store`, as OIDC Back-Channel Logout 1.0 section 2.8
    /// asks of the logout endpoint.
    pub async fn handle_backchannel_logout(
        state: State<BackChannelLogoutHandler>,
        params: Form<LogoutParams>,
    ) -> Response {
        let status = match Self::handle_outcome(state, params).await {
            Ok(status) | Err(status) => status,
        };
        (status, [(header::CACHE_CONTROL, "no-store")]).into_response()
    }

    /// The status the endpoint answers with, `Ok` for a token acted on and
    /// `Err` for one refused.
    pub(crate) async fn handle_outcome(
        State(handler): State<BackChannelLogoutHandler>,
        Form(params): Form<LogoutParams>,
    ) -> Result<StatusCode, StatusCode> {
        let claims = handler.validate_logout_token(&params.logout_token).await?;

        // Replay protection: `validate_logout_token` guarantees a `jti`, so
        // refuse to act on the same `(issuer, jti)` twice within the IAT
        // window. Without this an attacker who captures a valid logout
        // token can re-fire it for as long as its `iat` stays acceptable.
        let Some(ref jti) = claims.jti else {
            return Err(StatusCode::BAD_REQUEST);
        };
        handler.admit_jti(&claims.iss, jti).await?;
        // Until the token has been acted on, its pair is in flight (recording
        // it set that): a resend meanwhile is told to come again, and a
        // delivery that ends any other way than done (a failure, a dropped
        // request) leaves the pair forgotten so the resend is acted on.
        let acting = ActingOn {
            log: Arc::clone(&handler.replay),
            issuer: claims.iss.clone(),
            jti: jti.clone(),
            outcome: None,
            done: false,
        };
        let outcome = handler.act_on(&claims).await;
        acting.finish(outcome.is_ok()).await;
        outcome
    }

    /// End the sessions a verified, admitted token names.
    async fn act_on(&self, claims: &LogoutTokenClaims) -> Result<StatusCode, StatusCode> {
        let handler = self;
        tracing::info!(
            iss = %loggable(&claims.iss),
            has_sub = claims.sub.is_some(),
            has_sid = claims.sid.is_some(),
            "back-channel logout: invalidating session(s)"
        );

        // If `sid` is present, invalidate the specific session mapped to this
        // OIDC session ID. Look up by `(issuer, sid)`; `sid` alone is not
        // unique across providers. When the `sid` maps to a session, that
        // session ends, and older logins of the same `sid` below: the token
        // is a statement about one IdP session, and its `sub` (OIDC Back-Channel Logout 1.0 §2.4 asks for
        // every session of the subject only when there is no `sid`) must not
        // widen it to the user's other sessions.
        //
        // Each session is ended in the registry first; its records are
        // dropped (all but the `sid` mapping of one ended by its `sid`) and
        // its audit row written only once the registry confirmed.
        // A revocation the registry could not carry out leaves the session
        // live, so its records stay for the retry, the `jti` is forgotten
        // (the resend is not a replay) and the answer is retryable: OIDC
        // Back-Channel Logout 1.0 section 2.8 has the OP retry on a non-200.
        //
        // The token is noted first, for a login the provider vouched for
        // before it that records its session after this lookup.
        let noted = handler.note(claims).await;
        let sid_outcome = handler.end_by_sid(claims).await;

        // End the sessions of the IdP subject that THIS issuer established
        // when the token has no `sid`, or its `sid` maps to nothing (the
        // mapping was dropped at capacity: the session may be live, and a
        // logout that ends nothing is the worse failure). A `sid` that maps to
        // a session that has ended already names that session alone, so the
        // subject's others stay, but for older logins of the same `sid`,
        // whose own mapping is gone. A `sid` that maps to a session of another
        // tenant may be that of a login of this one as well: those of the
        // subject that may have carried it end. The sid map records
        // `(issuer, sid)` and its subject registry records
        // `(issuer, sub) -> (local user, session)`, the latter for every OAuth
        // login including one whose ID token had no `sid`. `sub` is the IdP's
        // own identifier and is looked up as such: after account linking it
        // differs from the local user id the session is registered under, so
        // each hit carries that id for the registry call. A subject with no
        // entry under `claims.iss` was not authenticated by it, and an IdP
        // must not be able to log out users it never authenticated, nor end
        // sessions that came from another issuer or from a password or
        // passkey login.
        let named = match sid_outcome {
            SidOutcome::Failed => None,
            SidOutcome::Ended(mapped) | SidOutcome::Gone(mapped) => Some(Named::OthersOf(mapped)),
            SidOutcome::Unmapped => Some(Named::All),
            SidOutcome::OutOfScope => Some(Named::BySid),
        };
        let (failed, matched) = match named {
            None => (true, true),
            Some(named) => {
                let by_sub = handler.end_by_sub(claims, named).await;
                let matched = matches!(sid_outcome, SidOutcome::Ended(_)) || by_sub.found > 0;
                (by_sub.failed, matched)
            }
        };

        if failed || !noted {
            // The token did its work only in part. Leave it unspent so the
            // IdP's resend acts on what is left; the sessions already ended
            // are out of the map and are not ended twice.
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }

        if !matched {
            // The token verified and named nothing this instance can find.
            // The answer stays `200`, as the OIDC specification has it for a
            // session the endpoint does not know; the count is how an
            // operator sees instances that do not share a `sid` store.
            tracing::warn!(
                iss = %loggable(&claims.iss),
                "back-channel logout: the token verified but no session was found"
            );
            if let Some(metrics) = &handler.metrics {
                metrics.back_channel_logout_unmatched();
            }
        }

        Ok(StatusCode::OK)
    }

    /// Refuse a token whose `(issuer, jti)` was seen before (a replay), or
    /// that the replay log has no room to record or could not be asked
    /// (retryable); record it otherwise.
    ///
    /// The log forgets entries older than `JTI_RETENTION` (the full
    /// span over which one token's `iat` is accepted). The in-process log
    /// holds [`JTI_CACHE_MAX`] live entries per issuer and refuses its new
    /// pair at that bound; it never forgets a live one to make room, and
    /// holds the other issuers' entries apart.
    async fn admit_jti(&self, iss: &str, jti: &str) -> Result<(), StatusCode> {
        let recorded = match self.replay.record(iss, jti, self.clock.now()).await {
            Ok(recorded) => recorded,
            Err(e) => {
                tracing::warn!(
                    iss = %loggable(iss),
                    error = %e,
                    "back-channel logout: the replay log could not be asked; \
                     refusing the token (retryable)"
                );
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        };
        match recorded {
            Recorded::New => {}
            Recorded::InFlight => {
                tracing::info!(
                    iss = %loggable(iss),
                    "back-channel logout: the first delivery of this token is still being \
                     acted on; asking for a resend"
                );
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            Recorded::Replay => {
                tracing::warn!(
                    iss = %loggable(iss),
                    "back-channel logout: jti replay rejected"
                );
                return Err(StatusCode::BAD_REQUEST);
            }
            Recorded::Full => {
                // This issuer's partition of the log is full of live entries
                // and forgets none of them. The token was not recorded, so
                // the IdP's retry is accepted once entries age out; other
                // issuers' tokens are unaffected.
                tracing::warn!(
                    iss = %loggable(iss),
                    capacity = JTI_CACHE_MAX,
                    "back-channel logout jti log is full of this issuer's live entries; \
                     refusing the token (retryable) rather than forgetting a live one"
                );
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        Ok(())
    }
}

mod ending;
mod global;
mod jti_log;
mod provider_lookup;
mod unknown_issuers;
mod verify;
use ending::{Named, SidOutcome};
pub use provider_lookup::LogoutProviderError;

#[cfg(test)]
mod audit_tests;
#[cfg(test)]
mod failure_tests;
#[cfg(test)]
mod in_flight_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod note_failure_tests;
#[cfg(test)]
mod scoping_tests;
#[cfg(test)]
mod shared_tests;
#[cfg(test)]
mod tenant_tests;
#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "valkey"))]
mod valkey_tests;
