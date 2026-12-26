//! Authentication service: orchestrates identity lookup, factor verification,
//! and session management.
//!
//! Hold an `Arc<AuthnService<…>>` in Axum state. The login flow is:
//!
//! 1. [`RequestAuthnService::begin_login`]: identifies the user, starts the MFA chain.
//! 2. [`RequestAuthnService::prepare_factor`]: for challenge-based factors (EmailOtp),
//!    generates and stores the challenge, returns data for the app to deliver.
//!    For simple factors (Password, TOTP, HOTP), returns `Ready` immediately.
//! 3. [`RequestAuthnService::verify_factor`]: verifies the credential the user submits.
//!
//! # Enforcing session validity on protected routes
//!
//! [`AuthGate::authenticated`](crate::stack::AuthGate::authenticated) checks
//! `is_authenticated()` on the session state, but does **not** consult the
//! session registry. If you use [`AuthnServiceBuilder::with_registry`] for
//! forced-logout support, gate the routes with
//! [`AuthGate::live`](crate::stack::AuthGate::live) instead:
//!
#![cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
#![cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
//! use axess_core::authn::AuthnService;
//! use axess_core::stack::prelude::*;
//! use axess_core::stack::{AuthGate, Guarded, Stacked};
//! use axum::{Router, routing::get};
//! # use axess_core::authn::{FactorOutcome, RequestAudit};
//! # use axess_core::testing::{test_csrf, test_edge, test_signing_key};
//! # use axess_core::{AuthSession, AuthStack, principal::SessionPrincipals};
//! # use axess_core::session::UnrecordedSessionEnds;
//! # use axess_core::{InMemoryBackend, MemorySessionRegistry, MemorySessionStore};
//! # use axess_core::{SessionRegistry, Sessions};
//! # use axum::{body::Body, http::Request};
//! # use tower::ServiceExt;
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let store = InMemoryBackend::new()
//! #     .with_default_tenant("acme", "Acme Inc.")
//! #     .with_user_password("alice", "acme", "Sample2+Sample");
//! # let (registry, my_handler) = (MemorySessionRegistry::new(), || async { "signed in" });
//! # let alice = axess_identity::testing::user("alice");
//!
//! let authn = AuthnService::builder_from_backend(store)
//!     .with_registry(registry.clone())
//!     .build();
//!
//! let validator = authn.session_validator();
//!
//! let routes: Router<Stacked<Guarded>> = Router::new()
//!     .route("/api/protected", get(my_handler))
//!     .gate(AuthGate::live(validator));
//! # let logins = authn.clone();
//! # let login = move |session: AuthSession, audit: RequestAudit| async move {
//! #     let service = logins.with_audit_context(audit);
//! #     let login = service.login_with_password("alice", "acme", "Sample2+Sample", &session).await;
//! #     matches!(login, Ok(FactorOutcome::Authenticated)).to_string()
//! # };
//! # let routes = routes.route("/login", get(login));
//! # // No registry behind the sessions, so the gate alone asks it.
//! # let sessions = Sessions::without_registry_insecure(
//! #     MemorySessionStore::new(), test_signing_key(42), UnrecordedSessionEnds::insecure(),
//! # );
//! # let stack = AuthStack::new((), test_edge());
//! # let routes = stack
//! #     .guarded(routes)
//! #     .csrf(test_csrf())
//! #     .sessions(sessions, SessionPrincipals::session())?;
//! # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
//! # let answer = app.clone().oneshot(Request::get("/login").body(Body::empty())?).await?;
//! # let set = answer.headers().get_all("set-cookie").iter();
//! # let cookies: Vec<_> = set.filter_map(|c| c.to_str().ok()?.split(';').next()).collect();
//! # let cookie = cookies.join("; ");
//! # let status = async |path: &str, cookie: &str| {
//! #     let asked = Request::get(path).header("cookie", cookie).body(Body::empty());
//! #     Ok::<_, Box<dyn std::error::Error>>(app.clone().oneshot(asked?).await?.status())
//! # };
//! # assert_eq!(status("/api/protected", "").await?, 401);
//! # assert_eq!(status("/api/protected", &cookie).await?, 200);
//! # registry.invalidate_user(&alice).await?;
//! # assert_eq!(status("/api/protected", &cookie).await?, 401);
//! # Ok(())
//! # }
//! ```
//!
//! [`SessionValidator`] is a lightweight, `Clone` handle that avoids threading
//! the full `AuthnService` generic type through your middleware stack.

// ── Sub-modules ──────────────────────────────────────────────────────────────

mod account;
mod builder;
mod chosen_password;
mod detached;
mod factor_pipeline;
mod factor_secrets;
mod identity_store;
#[cfg(feature = "device")]
mod known_device;
pub(crate) mod log_text;
mod login;
#[cfg(feature = "oauth")]
mod logout_audit;
pub mod outcomes;
mod pending_entries;
#[cfg(any(feature = "oauth", feature = "fido2", feature = "ldap"))]
pub mod provider_reload;
mod refresh_tokens;
mod reset_cooldown;
mod revocation;
mod rotation;
mod session_end_audit;
mod session_limit;
mod sessions;
#[cfg(feature = "device")]
pub mod step_up;
mod unchecked_session;
#[cfg(test)]
mod unverified_tests;
mod verification;

#[cfg(feature = "fido2")]
pub(crate) mod fido2_service;

#[cfg(feature = "ldap")]
mod ldap_service;

#[cfg(feature = "oauth")]
pub(crate) mod oauth_service;

pub mod session_validator;

pub use account::SIGNUP_SESSION_NOT_REGISTERED_REASON;
pub use builder::{
    AuthnBuildError, AuthnServiceBuilder, DEFAULT_CANDIDATE_TTL, DEFAULT_FLOW_TTL,
    DEFAULT_MAX_LIVE_RESET_TOKENS, DEFAULT_MAX_PASSWORD_RESET_TTL, DEFAULT_PASSWORD_RESET_COOLDOWN,
    DEFAULT_SIGNUP_VERIFICATION_TTL, ProfileSetting, RESET_COOLDOWN_CAPACITY,
};
#[cfg(feature = "oauth")]
pub use builder::{DEFAULT_JWKS_REFRESH_INTERVAL, DEFAULT_SID_MAP_CAPACITY};
pub use chosen_password::ChosenPasswordError;
#[cfg(feature = "fido2")]
pub use fido2_service::DiscoverableLogin;
#[cfg(feature = "oauth")]
pub use oauth_service::{OAUTH_REVOCATION_REQUESTED_REASON, OAuthCallbackRoute, ScopedOAuth};
pub use outcomes::{
    FactorOutcome, LoginOutcome, PrepareOutcome, SignupOutcome, SignupVerification,
};
#[cfg(any(feature = "oauth", feature = "fido2", feature = "ldap"))]
pub use provider_reload::BuiltProvider;
#[cfg(feature = "fido2")]
pub use provider_reload::ReloadFido2;
#[cfg(feature = "oauth")]
pub use provider_reload::{
    CLIENT_OWNERSHIP_ATTESTED_REASON, CLIENT_PAIR_HAND_OVER_REQUESTED_REASON,
    CLIENT_PAIR_HANDED_OVER_REASON,
};
#[cfg(any(feature = "oauth", feature = "fido2", feature = "ldap"))]
pub use provider_reload::{
    DEFAULT_PROVIDER_VALIDATION_TIMEOUT, PROVIDER_CHANGE_UNDONE_REASON, PROVIDER_SOURCE_REASON,
    ProviderChange, ProviderChangeError, ProviderChangeKind, ProviderEntry, ProviderFollower,
    ProviderKey, ProviderReloadError, ProviderSource, ProviderSourceError, ReadCause,
};
pub use revocation::{
    Actor, OTHER_SESSIONS_NOT_ENDED_REASON, OtherSessionsError, REFRESH_TOKENS_NOT_REVOKED_REASON,
};
pub use session_validator::{
    ActiveSessionsError, NoSessionRegistryError, SessionUnverified, SessionValidator,
};
#[cfg(feature = "device")]
pub use step_up::{
    StepUpPolicy, StepUpPolicyBuilder, decide_step_up_for_optional, decide_step_up_for_user,
};

// ── Imports ──────────────────────────────────────────────────────────────────

use crate::authn::store::{FactorStore, IdentityStore};
use axess_clock::Clock;
use std::sync::Arc;

// ── AuthnService ──────────────────────────────────────────────────────────────

/// Authentication service: orchestrates identity lookup, factor verification,
/// and session management.
///
/// Generic over:
/// - `I`: [`IdentityStore`]
/// - `F`: [`FactorStore`] (same error type as `I`)
///
/// RNG and Clock are held as `Arc<dyn SecureRng>` / `Arc<dyn Clock>` so
/// the service shape is `AuthnService<I, F>` regardless of which
/// concrete RNG / clock the adopter wires in. Swap clocks for DST via
/// [`AuthnServiceBuilder::with_clock`] without changing the type; adopters
/// can store the service in `Arc<AppState>` and inject a `MockClock`
/// for tests against the same `<I, F>` shape.
/// A cheap handle over one `Arc` of shared collaborators.
///
/// This is the application-lifetime half: keep one in application state.
/// It cannot write an audit event, because it does not know who the client
/// is. The methods that can are on [`RequestAuthnService`], which
/// [`with_audit_context`](Self::with_audit_context) derives per request
/// from the request's [`RequestAudit`](crate::authn::RequestAudit), and
/// [`without_client`](Self::without_client) for a flow that attributes no
/// client.
///
/// Cloning is a refcount bump. Construction goes through
/// [`AuthnService::builder`], because the collaborators must be settled
/// before they are shared.
pub struct AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore,
{
    pub(crate) inner: Arc<AuthnServiceBuilder<I, F>>,
}

// Cloneable whatever `I` and `F` are, because both sit behind the `Arc`.
// `#[derive(Clone)]` would emit `I: Clone, F: Clone` bounds and so refuse
// the stores adopters actually have.
impl<I, F> Clone for AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore,
{
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// An [`AuthnService`] bound to one request's client metadata.
///
/// Every method that can write an audit event lives here and nowhere else,
/// so a row with no client address is not a thing a caller can produce by
/// forgetting a step: there is no `begin_login` to forget it on. Derive one
/// per request with
/// [`AuthnService::with_audit_context`](AuthnService::with_audit_context)
/// and let it die with the request. A flow whose rows attribute no client
/// derives its own with
/// [`AuthnService::without_client`](AuthnService::without_client), by
/// name.
///
/// It derefs to the service, so the application-scoped methods
/// ([`check_session`](AuthnService::check_session), the capability
/// predicates, the revocation calls) are reachable through it and a handler
/// needs only the one handle.
///
/// **Do not store one.** It pins that client's address for as long as it
/// lives, so a copy kept in application state would stamp a stale address
/// onto every later event: a quieter kind of wrong than a missing one,
/// because the rows look complete.
pub struct RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore,
{
    service: AuthnService<I, F>,
    /// Client metadata stamped onto every event this handle emits. Not
    /// optional: holding one is what the type means.
    pub(crate) audit: Arc<crate::authn::event::AuditContext>,
    /// The IPv6 grouping of the edge that resolved the request's address,
    /// which the login throttle keys that address under.
    pub(crate) ipv6_grouping: crate::client_address::Ipv6Grouping,
}

// Same reason as `AuthnService`'s hand-written impl: a derive would demand
// `I: Clone, F: Clone` and so refuse the stores adopters actually have.
impl<I, F> Clone for RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore,
{
    fn clone(&self) -> Self {
        Self {
            service: self.service.clone(),
            audit: Arc::clone(&self.audit),
            ipv6_grouping: self.ipv6_grouping,
        }
    }
}

impl<I, F> std::ops::Deref for RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore,
{
    type Target = AuthnService<I, F>;

    fn deref(&self) -> &Self::Target {
        &self.service
    }
}

impl<B> AuthnService<B, B>
where
    B: crate::authn::store::AuthnBackend + Clone,
{
    /// Create a new service from a backend that implements both
    /// [`IdentityStore`] and [`FactorStore`] (typical SQL pattern).
    /// Equivalent to `AuthnService::new(backend.clone(), backend)`:
    /// removes the universal `(b.clone(), b)` ceremony at every example.
    pub fn from_backend(backend: B) -> Self {
        Self::new(backend.clone(), backend)
    }

    /// Start configuring a service from a dual-role backend.
    pub fn builder_from_backend(backend: B) -> AuthnServiceBuilder<B, B> {
        AuthnService::builder(backend.clone(), backend)
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Create a service with OS RNG, system clock and no customisation.
    ///
    /// Shorthand for `AuthnService::builder(identity, factors).build()`.
    /// Reach for [`builder`](Self::builder) to set a clock, registry,
    /// metrics, providers, or the audit-context policy.
    pub fn new(identity: I, factors: F) -> Self {
        Self::builder(identity, factors).build()
    }

    /// Start configuring a service.
    pub fn builder(identity: I, factors: F) -> AuthnServiceBuilder<I, F> {
        AuthnServiceBuilder::new(identity, factors)
    }

    /// Derive the request-scoped handle that can authenticate, stamping
    /// every event it emits with the request's audit record.
    ///
    /// The record is the one the [`RequestAudit`](crate::authn::RequestAudit)
    /// extractor builds from what the stack resolved, so a row a handler
    /// writes carries the client address the edge resolved and never one
    /// the handler assembled. Call it once per request, and let the result
    /// die with the request:
    ///
    #[cfg_attr(all(feature = "testing", feature = "memory"), doc = "```")]
    #[cfg_attr(not(all(feature = "testing", feature = "memory")), doc = "```ignore")]
    /// use axess_core::authn::{AuthnService, FactorOutcome, RequestAudit};
    /// use axess_core::stack::App;
    /// use axess_core::{AuthSession, InMemoryBackend};
    /// use axum::{Form, http::StatusCode};
    /// # use axess_core::{AuthStack, MemorySessionStore, principal::SessionPrincipals};
    /// # use axess_core::testing::{test_edge, test_sessions};
    /// # use axum::{Router, body::Body, http::Request, routing::post};
    /// # use tower::ServiceExt;
    ///
    /// /// Your own stores in place of `InMemoryBackend`.
    /// type Authn = AuthnService<InMemoryBackend, InMemoryBackend>;
    /// # #[derive(serde::Deserialize)]
    /// # struct LoginForm { identifier: String, password: String }
    ///
    /// async fn post_login(
    ///     App(authn): App<Authn>,
    ///     session: AuthSession,
    ///     audit: RequestAudit, // the extractor; reads what the edge resolved
    ///     Form(form): Form<LoginForm>,
    /// ) -> Result<&'static str, StatusCode> {
    ///     let service = authn.with_audit_context(audit);
    ///     let outcome = service
    ///         .login_with_password(&form.identifier, "acme", &form.password, &session)
    ///         .await;
    ///     match outcome {
    ///         Ok(FactorOutcome::Authenticated) => Ok("signed in"),
    ///         Ok(_) => Err(StatusCode::UNAUTHORIZED),
    ///         Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    ///     }
    /// }
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let store = InMemoryBackend::new()
    /// #     .with_default_tenant("acme", "Acme Inc.")
    /// #     .with_user_password("alice", "acme", "Sample2+Sample");
    /// # let authn = AuthnService::builder_from_backend(store.clone()).build();
    /// # let stack = AuthStack::new(authn, test_edge());
    /// # let sessions = test_sessions(MemorySessionStore::new());
    /// # let routes = stack
    /// #     .session_without_csrf(Router::new().route("/login", post(post_login)))
    /// #     .sessions(sessions, SessionPrincipals::session())?;
    /// # let app = stack.edge(routes).serve().into_test_router(([127, 0, 0, 1], 40_000).into());
    /// # for (password, status) in [("Sample2%2BSample", 200), ("wrong", 401)] {
    /// #     let form = format!("identifier=alice&password={password}");
    /// #     let asked = Request::post("/login")
    /// #         .header("content-type", "application/x-www-form-urlencoded")
    /// #         .body(Body::from(form))?;
    /// #     assert_eq!(app.clone().oneshot(asked).await?.status(), status);
    /// # }
    /// # let rows = store.identity_store().events();
    /// # assert!(!rows.is_empty() && rows.iter().all(|row| row.ip_address.is_some()));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The login goes through `service` because there is no other way to make
    /// it: `login_with_password`, `begin_login` and `verify_factor` are on
    /// [`RequestAuthnService`], not on this type. Were they on both, a call
    /// on `authn` would write its row with no address, which in a login
    /// handler is the failed-password row: the one a brute-force query
    /// counts.
    ///
    /// The collaborators are shared, so this costs a refcount bump and one
    /// small allocation; only the context differs between handles.
    pub fn with_audit_context(
        &self,
        audit: crate::authn::RequestAudit,
    ) -> RequestAuthnService<I, F> {
        let (record, grouping) = audit.into_parts();
        self.request_handle(record, grouping)
    }

    /// Derive the handle of a flow whose rows attribute no client: every
    /// row it writes has no client address and no user agent, and its
    /// `ip_source` is
    /// [`IpSource::Unknown`](crate::authn::event::IpSource::Unknown), which
    /// says so.
    ///
    /// axess's own such flows are three: a session the session layer ends
    /// ([`session_end_audit`](Self::session_end_audit)), whose request is
    /// not what ended it; an IdP back-channel logout
    #[cfg_attr(
        feature = "oauth",
        doc = "([`backchannel_logout_audit`](Self::backchannel_logout_audit)),"
    )]
    #[cfg_attr(not(feature = "oauth"), doc = "(`backchannel_logout_audit`),")]
    /// whose
    /// request comes from the IdP, not from the user; and a provider change
    /// the follower makes, with no request at all.
    ///
    /// It is not for a request a client made. Under
    /// [`ThrottleKey::AccountAndAddress`](crate::authn::types::ThrottleKey::AccountAndAddress)
    /// a login through it is throttled on the account alone, for every
    /// address, and a tenant with an IP policy refuses it, since there is
    /// no address to test; each is logged at `error`. A handler takes its
    /// request's [`RequestAudit`](crate::authn::RequestAudit) and calls
    /// [`with_audit_context`](Self::with_audit_context).
    pub fn without_client(&self) -> RequestAuthnService<I, F> {
        self.request_handle(
            crate::authn::event::AuditContext::default(),
            crate::client_address::Ipv6Grouping::default(),
        )
    }

    fn request_handle(
        &self,
        record: crate::authn::event::AuditContext,
        ipv6_grouping: crate::client_address::Ipv6Grouping,
    ) -> RequestAuthnService<I, F> {
        RequestAuthnService {
            service: self.clone(),
            audit: Arc::new(record),
            ipv6_grouping,
        }
    }

    /// The security profile the service was built under, if its builder
    /// was put under one by
    /// [`ProfileValues::authn_service_builder`](crate::profile::ProfileValues::authn_service_builder).
    /// A service built under a profile holds every setting the profile
    /// governs at the profile's value or tighter, except the ones
    /// [`profile_deviations`](Self::profile_deviations) lists.
    #[must_use]
    pub fn security_profile(&self) -> Option<crate::profile::SecurityProfile> {
        self.inner.security_profile()
    }

    /// The settings the service may hold below its security profile: each
    /// was waived by name on the builder
    /// ([`waive_profile_floor`](AuthnServiceBuilder::waive_profile_floor)).
    /// A setting held at build is listed when its value is looser than the
    /// profile's; a lockout setting held at run time
    /// ([`ProfileSetting::held_at_run_time`]) is listed whenever it is
    /// waived, as which tenants' policies are looser is not known at build.
    /// Empty for a service that holds its profile, and for one built under
    /// none.
    #[must_use]
    pub fn profile_deviations(&self) -> &[ProfileSetting] {
        self.inner.profile_deviations()
    }

    /// Return the OAuth provider registry as of this call.
    ///
    /// The registry is a snapshot: a later reload or removal does not change
    /// it, call again to see the current one.
    ///
    /// Use `oauth_providers().provider_names()` or `oauth_providers().provider_count()`
    /// to list or count the configured providers, and
    /// `oauth_providers().providers()` for the providers themselves. A
    /// back-channel logout handler takes
    /// [`live_oauth_providers`](Self::live_oauth_providers) instead, which
    /// follows a reload.
    #[cfg(feature = "oauth")]
    pub fn oauth_providers(&self) -> Arc<crate::federation::oauth::OAuthProviderRegistry> {
        self.inner.oauth_providers.load()
    }

    /// The OAuth providers of this service as they are whenever they are
    /// read, a later reload or removal included. Hand it to
    /// [`BackChannelLogoutHandler::for_live_providers`](crate::federation::backchannel_logout::BackChannelLogoutHandler::for_live_providers)
    /// so a logout token is verified by the providers in force.
    #[cfg(feature = "oauth")]
    #[must_use]
    pub fn live_oauth_providers(&self) -> crate::federation::oauth::LiveOAuthProviders {
        self.inner.oauth_providers.live()
    }

    /// The per-tenant provider source, when one is configured with
    /// [`with_tenant_oauth_providers`](AuthnServiceBuilder::with_tenant_oauth_providers).
    /// Hand it to
    /// [`BackChannelLogoutHandler::with_tenant_providers`](crate::federation::backchannel_logout::BackChannelLogoutHandler::with_tenant_providers)
    /// so a logout token from a tenant's IdP is recognised.
    #[cfg(feature = "oauth")]
    pub fn tenant_oauth_providers(
        &self,
    ) -> Option<Arc<dyn crate::federation::oauth_tenant::TenantOAuthProviders>> {
        self.inner.tenant_oauth_providers.clone()
    }

    /// The OIDC `sid` map this service fills on every OAuth login that
    /// carries a `sid`. Hand it to
    /// [`BackChannelLogoutHandler::for_live_providers`](crate::federation::backchannel_logout::BackChannelLogoutHandler::for_live_providers)
    /// and the front-channel handler so an IdP-initiated logout finds the
    /// sessions this service created. Clones share one map.
    ///
    /// With a shared store set by
    /// [`with_sid_store`](AuthnServiceBuilder::with_sid_store) this is the
    /// in-process map, which the login path does not fill: point the
    /// handlers at [`sid_store`](Self::sid_store) with their `with_sid_store`.
    #[cfg(feature = "oauth")]
    pub fn sid_map(&self) -> crate::federation::sid_map::SidMap {
        self.inner.sid_map.clone()
    }

    /// The store the login path fills: the one set with
    /// [`with_sid_store`](AuthnServiceBuilder::with_sid_store), else the
    /// in-process [`sid_map`](Self::sid_map). Hand it to the back-channel and
    /// front-channel handlers so they read what the login wrote.
    #[cfg(feature = "oauth")]
    pub fn sid_store(&self) -> Arc<dyn crate::federation::sid_store::SidStore> {
        self.inner.sid_store()
    }

    /// `true` when at least one OAuth/OIDC provider has been registered
    /// via [`with_oauth_provider`](AuthnServiceBuilder::with_oauth_provider). Sugar over
    /// [`oauth_providers`](AuthnService::oauth_providers)`.provider_count() > 0`
    /// for the common yes/no check.
    #[cfg(feature = "oauth")]
    pub fn has_oauth_providers(&self) -> bool {
        self.inner.oauth_providers.load().provider_count() > 0
    }

    /// `true` when a FIDO2/WebAuthn provider has been attached via
    /// [`with_fido2`](AuthnServiceBuilder::with_fido2). Adopters typically already hold
    /// a handle to the provider they wired in; this predicate exists so
    /// adopters that only need "is it configured?" don't have to keep
    /// their own bookkeeping in sync with the service.
    #[cfg(feature = "fido2")]
    pub fn has_fido2(&self) -> bool {
        self.inner.fido2.load().is_some()
    }

    /// `true` when an LDAP provider has been attached via
    /// [`with_ldap`](AuthnServiceBuilder::with_ldap). See
    #[cfg_attr(feature = "fido2", doc = "[`has_fido2`](Self::has_fido2)")]
    #[cfg_attr(not(feature = "fido2"), doc = "`has_fido2`")]
    /// for rationale.
    #[cfg(feature = "ldap")]
    pub fn has_ldap(&self) -> bool {
        self.inner.ldap.load().is_some()
    }

    /// Whether a session registry is wired on this service. Adopters checking
    /// before calling the revocation methods can use this to short-circuit and
    /// return a clearer error than [`NoSessionRegistryError`] from deep
    /// inside a handler.
    pub fn has_session_registry(&self) -> bool {
        self.inner.registry.is_some()
    }

    /// Enumerate the active sessions of a user, by their keys
    /// ([`ReadOnlySession::session_key`](crate::session::ReadOnlySession::session_key)
    /// names the caller's own among them). Used by admin session lists,
    /// concurrent-session-limit enforcement, and by "kill every other
    /// session" flows that need to read the active set before filtering
    /// out the current session.
    ///
    /// # Errors
    ///
    /// [`ActiveSessionsError::NoRegistry`] when no registry is wired, and
    /// [`ActiveSessionsError::Registry`] when the registry could not list the
    /// user's sessions: an outage is never answered with an empty list.
    ///
    /// # Example
    ///
    /// The list a "your devices" page shows, oldest first, with the caller's own
    /// session marked:
    ///
    #[doc = include_str!("service/active_sessions.md")]
    pub async fn active_sessions(
        &self,
        user_id: &crate::authn::ids::UserId,
    ) -> Result<Vec<crate::session::id::SessionKey>, ActiveSessionsError> {
        match &self.inner.registry {
            Some(reg) => reg
                .active_sessions(user_id)
                .await
                .map_err(ActiveSessionsError::Registry),
            None => Err(ActiveSessionsError::NoRegistry(NoSessionRegistryError)),
        }
    }

    /// Create a [`SessionValidator`] that checks registry validity.
    ///
    /// Hand it to [`AuthGate::live`](crate::stack::AuthGate::live) and to
    /// the authorization gates' handle to enforce registry-based session
    /// checks on protected routes, without threading the full `AuthnService`
    /// type through your routes.
    pub fn session_validator(&self) -> SessionValidator {
        SessionValidator {
            registry: self.inner.registry.clone(),
            identity: None,
            audit: self.session_end_audit(),
        }
    }

    /// Create a [`SessionValidator`] that **also** cross-checks the session's
    /// stated `tenant_id` against the user's actual tenant on every call.
    ///
    /// Adds one `IdentityLookup::get_user_tenant` lookup per `is_valid` call: wire
    /// this when your threat model includes session-store tampering or
    /// cross-environment session bleed (shared keys across dev/prod, backup
    /// restored after compromise, etc.). For deployments where the session
    /// store sits inside the same trust boundary as the identity store,
    /// the lookup overhead is wasted; use [`session_validator`](Self::session_validator)
    /// in that case.
    pub fn session_validator_with_identity_check(&self) -> SessionValidator {
        SessionValidator {
            registry: self.inner.registry.clone(),
            identity: Some(Arc::new(session_validator::IdentityWrapper(
                self.inner.identity.clone(),
            ))),
            audit: self.session_end_audit(),
        }
    }
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Stamp the builder with `self.inner.clock.now()` and dispatch the
    /// resulting [`AuthEvent`](crate::authn::event::AuthEvent) to the
    /// identity store, logging at `tracing::error!` if the store
    /// rejects the write.
    ///
    /// This is the canonical audit-emit entry point for the crate.
    /// The vast majority of audit emits share the shape
    /// `builder.build_at(self.inner.clock.now())` followed by an identity
    /// `record_event` that must not block the request flow on store
    /// failure. Threading the clock through the builder finisher at
    /// every call site obscures intent (the timestamp is always *now*)
    /// and risks drift if the clock dependency ever changes shape
    /// (matching how the RNG threading was retrofitted). `emit_audit`
    /// centralises the `clock + record + log` pattern so call sites
    /// read as `self.emit_audit(builder.with_factor(kind)).await`:
    /// the audit content is what the reader cares about.
    ///
    /// Audit-store outages surface as `tracing::error!` (with
    /// `event_type` and `event_status` context) **and** as
    /// [`AuthnError::Store`](crate::authn::error::AuthnError::Store): the
    /// flow stops. An authentication that is not recorded has not, for
    /// evidence purposes, happened, and a deployment that offers this
    /// catalogue as SOC 2 or PCI-DSS evidence cannot have it silently
    /// develop holes. The trade is availability: logins fail while the
    /// audit store does, so the sink belongs behind something durable
    /// (a local write shipped asynchronously) rather than a remote
    /// service on the request path.
    ///
    /// Every path that can reject a login emits before it returns, which
    /// is what keeps this from becoming a user-enumeration oracle: an
    /// unknown identifier and a wrong password both attempt an audit
    /// write, so an outage fails both identically.
    ///
    /// The underlying `record_event_or_log` is private;
    /// callers go through [`emit_audit`](Self::emit_audit) for the
    /// "now" case and [`emit_audit_at`](Self::emit_audit_at) for the
    /// captured-timestamp case. A row whose failed write must not fail
    /// the flow (the refusal of a password, written once the attempt is
    /// counted) goes through
    /// [`record_audit_carrying_on`](Self::record_audit_carrying_on), which
    /// stamps the same context and gives the store error back for the
    /// caller to log.
    pub(crate) async fn emit_audit(
        &self,
        builder: crate::authn::event::AuthEventBuilder,
    ) -> Result<(), crate::authn::error::AuthnError<I::Error>> {
        self.emit_audit_at(builder, self.inner.clock.now()).await
    }

    /// Stamp the builder with the given `event_time` and dispatch
    /// to the identity store, failing the flow on a store error exactly
    /// as [`emit_audit`](Self::emit_audit) does.
    ///
    /// Use this when several events in the same flow must share a
    /// single timestamp (e.g. a successful signup and the resulting
    /// `Authenticated` row should be the same instant): capture the
    /// time once upstream and pass it to each emit. Calls that just
    /// want "now" should use [`emit_audit`](Self::emit_audit).
    pub(crate) async fn emit_audit_at(
        &self,
        builder: crate::authn::event::AuthEventBuilder,
        event_time: axess_clock::Timestamp,
    ) -> Result<(), crate::authn::error::AuthnError<I::Error>> {
        self.audit_outcome_at(builder, event_time).await.map(|_| ())
    }

    /// As [`emit_audit_at`](Self::emit_audit_at), and tell whether the store
    /// kept the row or shed it: for a flow that does not go on without one.
    pub(crate) async fn audit_outcome_at(
        &self,
        builder: crate::authn::event::AuthEventBuilder,
        event_time: axess_clock::Timestamp,
    ) -> Result<crate::authn::store::AuditOutcome, crate::authn::error::AuthnError<I::Error>> {
        // With `record_audit_carrying_on`, the point every emit site funnels
        // through, and so where the per-request context is applied. It is
        // not optional here: reaching this method at all means a caller held a
        // `RequestAuthnService`, and the only ways to hold one are a request's
        // `RequestAudit` and `without_client()`, which says by name that the
        // flow attributes no client. So no row is written without one or the
        // other, and no runtime policy has a missing context to check for.
        let event = builder
            .with_recorded_context(&self.audit)
            .build_at(event_time);

        // Kept for the failure log only; formatting them is deferred to
        // that branch so a recorded event pays for no strings.
        let (event_type, event_status) = (event.event_type.clone(), event.event_status.clone());
        match self.inner.identity.record_event(event).await {
            Ok(crate::authn::store::AuditOutcome::Recorded) => {
                Ok(crate::authn::store::AuditOutcome::Recorded)
            }
            Ok(crate::authn::store::AuditOutcome::Shed) => {
                // A deliberate drop, not a failure: the sink is protecting
                // its storage. Proceed, and let the metric carry it.
                self.inner.metrics.audit.audit_event_shed();
                Ok(crate::authn::store::AuditOutcome::Shed)
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    event_type = ?event_type,
                    event_status = ?event_status,
                    "identity store rejected audit event; failing the flow rather \
                     than proceeding unrecorded"
                );
                self.inner.metrics.audit.audit_store_outage();
                Err(crate::authn::error::AuthnError::Store(e))
            }
        }
    }

    /// Stamp the builder with the request's context and the current time
    /// and dispatch it, as [`emit_audit`](Self::emit_audit) does, but give
    /// a store error back instead of failing the flow. For a row written
    /// after the attempt it records was counted, where refusing now would
    /// answer differently from a recorded refusal; the caller logs the
    /// error with what it knows. A shed row is counted as on every other
    /// path.
    pub(crate) async fn record_audit_carrying_on(
        &self,
        builder: crate::authn::event::AuthEventBuilder,
    ) -> Result<(), I::Error> {
        let event = builder
            .with_recorded_context(&self.audit)
            .build_at(self.inner.clock.now());
        if let crate::authn::store::AuditOutcome::Shed =
            self.inner.identity.record_event(event).await?
        {
            self.inner.metrics.audit.audit_event_shed();
        }
        Ok(())
    }
}

#[cfg(test)]
mod audit_context_wiring_tests {
    //! The seam these cover was unwired for an entire release: the context
    //! type, the extractor and the builder method all existed, and nothing
    //! joined them, so every audit row carried a null client IP while the
    //! documentation offered the catalogue as compliance evidence. Nothing
    //! failed, which is why nothing caught it.
    //!
    //! The case most worth a test is one that does not compile.
    //! `AuthnService` has no `emit_audit`, so "a route that forgot to wire a
    //! context" is not a state a test can construct, and no runtime policy
    //! has to catch it.

    use super::AuthnService;
    use crate::authn::RequestAudit;
    use crate::authn::event::{AuditContext, AuthEventBuilder, AuthEventType};
    use crate::testing::{MockFactorStore, MockIdentityStore};

    fn ctx_with_ip(ip: &str) -> AuditContext {
        AuditContext {
            ip_address: Some(ip.parse().expect("test literal is a valid address")),
            user_agent: Some("probe/1.0".to_owned()),
            ..Default::default()
        }
    }

    /// The property the wiring exists for: a handle carrying a context
    /// stamps it onto the event that reaches the sink.
    #[tokio::test]
    async fn context_reaches_the_stored_event() {
        let identity = MockIdentityStore::new();
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(axess_clock::testing::MockClock::at_reference())
            .build();

        service
            .with_audit_context(RequestAudit::for_test(ctx_with_ip("203.0.113.7")))
            .emit_audit(AuthEventBuilder::success(AuthEventType::Authenticated))
            .await
            .expect("emit must succeed");

        let events = identity.events();
        let event = events.last().expect("one event recorded");
        assert_eq!(
            event.ip_address,
            Some("203.0.113.7".parse().unwrap()),
            "the context's address must reach the stored event"
        );
        assert_eq!(event.user_agent.as_deref(), Some("probe/1.0"));
    }

    /// A flow that attributes no client still writes its row, with no
    /// address and a source that says so.
    ///
    /// Requiring a handle is not requiring an address. A policy that tested
    /// whether the *event* carried client metadata would fail every row of
    /// the flows that have none: a session the layer ends, an IdP
    /// back-channel logout, a provider change the follower makes.
    #[tokio::test]
    async fn an_honestly_empty_context_still_records() {
        let identity = MockIdentityStore::new();
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(axess_clock::testing::MockClock::at_reference())
            .build();

        service
            .without_client()
            .emit_audit(AuthEventBuilder::success(AuthEventType::Authenticated))
            .await
            .expect("a flow without a client still writes its row");

        let events = identity.events();
        assert_eq!(events.len(), 1);
        assert!(events[0].ip_address.is_none());
        assert_eq!(
            events[0].ip_source,
            crate::authn::event::IpSource::Unknown,
            "the row says it does not know, rather than claiming a source"
        );
    }

    /// The handle is a view over shared collaborators, not a second
    /// service: two request handles write to the same store, each with its
    /// own client.
    #[tokio::test]
    async fn request_handles_share_the_same_collaborators() {
        let identity = MockIdentityStore::new();
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(axess_clock::testing::MockClock::at_reference())
            .build();

        service
            .with_audit_context(RequestAudit::for_test(ctx_with_ip("203.0.113.7")))
            .emit_audit(AuthEventBuilder::success(AuthEventType::Authenticated))
            .await
            .expect("emit");
        service
            .with_audit_context(RequestAudit::for_test(ctx_with_ip("198.51.100.4")))
            .emit_audit(AuthEventBuilder::success(AuthEventType::Authenticated))
            .await
            .expect("emit");

        let events = identity.events();
        assert_eq!(events.len(), 2, "both handles wrote to the one store");
        assert_ne!(
            events[0].ip_address, events[1].ip_address,
            "each handle carried its own context"
        );
    }

    /// The request handle reaches the service's own methods, so a handler
    /// needs one handle and not two. Losing this would push handlers back
    /// to holding `state.authn` alongside the derived handle, which is the
    /// shape that wrote the address onto one call and not the other.
    #[tokio::test]
    async fn the_request_handle_derefs_to_the_service() {
        let service = AuthnService::builder(MockIdentityStore::new(), MockFactorStore::new())
            .with_clock(axess_clock::testing::MockClock::at_reference())
            .build();
        let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));

        assert!(!request.has_session_registry());
    }
}

#[cfg(test)]
mod audit_shed_tests {
    //! `Shed` exists so a sink can protect its storage without the flow
    //! treating that as a failure. The hazard it answers: every failed
    //! login writes a row, including for identifiers that do not exist,
    //! so an unauthenticated caller can drive writes at the store, and
    //! with no way to shed, exhausting it fails every login for everyone.

    use super::AuthnService;
    use crate::authn::RequestAudit;
    use crate::authn::event::{AuditContext, AuthEventBuilder, AuthEventType};
    use crate::authn::store::AuditOutcome;
    use crate::testing::{MockFactorStore, MockIdentityStore};

    /// A shed event does not fail the flow. An outage does. This is the
    /// whole distinction, and the reason `Result<(), E>` was not enough.
    #[tokio::test]
    async fn shedding_continues_the_flow_where_an_outage_fails_it() {
        let identity = MockIdentityStore::new();
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(axess_clock::testing::MockClock::at_reference())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));

        identity.arm_record_event_shedding();
        service
            .emit_audit(AuthEventBuilder::success(AuthEventType::Authenticated))
            .await
            .expect("a deliberate drop must not fail the flow");
        assert!(
            identity.events().is_empty(),
            "shed means nothing was stored"
        );

        identity.disarm_record_event_shedding();
        identity.arm_record_event_failure();
        service
            .emit_audit(AuthEventBuilder::success(AuthEventType::Authenticated))
            .await
            .expect_err("an outage must still fail the flow");
    }

    /// The distinction the type exists for: a sink that discards events
    /// must not claim to have recorded them.
    #[tokio::test]
    async fn a_discarding_sink_reports_shed_not_recorded() {
        use crate::authn::store::IdentityAuthnLog;

        let backend = crate::authn::store::NoopAuthnLog(MockIdentityStore::new());
        let outcome = backend
            .record_event(AuthEventBuilder::success(AuthEventType::Authenticated).build())
            .await
            .expect("noop sink never errors");

        assert_eq!(
            outcome,
            AuditOutcome::Shed,
            "a sink that discards must not report Recorded: that claims a \
             write which never happened, which is what made the audit gap \
             invisible in the first place"
        );
    }

    /// A real sink records, and says so.
    #[tokio::test]
    async fn a_writing_sink_reports_recorded() {
        use crate::authn::store::IdentityAuthnLog;

        let identity = MockIdentityStore::new();
        let outcome = identity
            .record_event(AuthEventBuilder::success(AuthEventType::Authenticated).build())
            .await
            .expect("mock sink never errors");

        assert_eq!(outcome, AuditOutcome::Recorded);
        assert_eq!(identity.events().len(), 1, "and actually wrote it");
    }
}
