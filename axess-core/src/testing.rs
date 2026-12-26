//! Test doubles for `axess-core`'s traits: mock stores, deterministic clocks
//! and random sources, fakes, in-process fixtures and record builders.
//!
//! The module exists only under `cfg(test)` or the `testing` feature, so a
//! production build cannot import it. Enable the feature on the
//! dev-dependency:
//!
//! ```toml
//! [dev-dependencies]
//! axess = { version = "0.22.0", features = ["testing"] }
//! ```
//!
//! A double for a feature-gated surface also needs that feature (`authz`,
//! `local-idp`).
//!
//! ## Contents
//!
//! A *mock* answers what the test tells it to. A *fixture* runs the
//! production code path against in-process state.
//!
//! ### Mocks
//!
//! - `mock_authn`: `MockFactorStore` / `MockIdentityStore` / `MockStoreError`,
//!   and `CallLog` for asserting the order of store calls.
//! - `mock_clock`: re-export of [`axess_clock::testing::MockClock`] and of
//!   [`axess_clock::testing::Shift`], a reading moved by a span in a test.
//! - `mock_random`: re-export of [`axess_rng::testing::MockRng`].
//! - `mock_refresh_store`: `MemoryRefreshTokenStore` + error type.
//! - `registry_double`: `RegistryDouble`, a session registry that records
//!   every call and takes a hook before and after each, so a test can delay,
//!   fail or hold a call, or act the moment one lands.
//! - `store_double`: `StoreDouble`, the same for a session store.
//! - `orders`: `every_order` runs two requests at once in every order of
//!   their session store calls.
//! - `faults`: `every_fault` runs a scenario once for each session store and
//!   registry call it makes, with that call failing.
//! - `valkey_fake` (tests of this crate only, feature `valkey-cache`): an
//!   in-memory Valkey keyspace
//!   that logs each command and runs a hook between two of them, so a race
//!   between pods is a deterministic test.
//! - `valkey_cluster` (tests of this crate only): the clustered client, the
//!   primaries and their slots, and the server's count of the scripts it ran
//!   and refused, for the live tests against a cluster.
//! - `valkey_server` (tests of this crate only): server state a live test
//!   sets besides keys, put back when the test ends, also when it fails.
//! - `valkey_sweep` (feature `valkey`): a key prefix no other run has
//!   used, and the removal, when the test that holds it ends, of every key
//!   on a live Valkey or cluster whose name holds it, whether the test
//!   passed or failed.
//! - `mock_policy` (feature `authz`): Cedar policy fixtures.
//! - `MockResolver` (re-exported from [`axess_identity::testing`]): `PrincipalResolver` stub.
//!
//! ### Fixtures
//!
//! - `local_idp` (feature `local-idp`): an in-process identity provider for
//!   workload-identity tests. It shares its signing primitives with the
//!   production
#![cfg_attr(
    feature = "local-idp",
    doc = "[`LocalIdp`](crate::local_idp::LocalIdp);"
)]
#![cfg_attr(not(feature = "local-idp"), doc = "`LocalIdp`;")]
//! the primitives
//!   live in
#![cfg_attr(feature = "local-idp", doc = "[`crate::local_idp::primitives`]")]
#![cfg_attr(not(feature = "local-idp"), doc = "`crate::local_idp::primitives`")]
//!   outside this module.
//! - `spire_agent` (feature `spire`, on Unix): an in-process SPIRE agent,
//!   the SPIFFE Workload API on a Unix socket or a loopback TCP port,
//!   serving the SVIDs and bundles a test sets. It plays rotations,
//!   dropped streams and refusals, with no SPIRE installed.
//! - `oauth_provider` (features `testing` and `oauth`): an
//!   `OAuthProviderConfig` discovered from an identity provider at a given
//!   address. With `axess_testing::oauth_wiremock`, which stands the
//!   provider up, it drives the `begin_oauth_login`, `finish_oauth_login`
//!   and `complete_oauth_login` ceremony with no real provider.
//!   `leave_finished_login` leaves a session as the callback does, for a test
//!   of the completion alone.
//!
//! The wiremock fixture, the tracing capture, the edge-value tables
//! (`durations`, `ipv6_forms`) and the cancellation helpers (`stall`) are in
//! the `axess-testing` crate, so no production dependency graph reaches
//! `wiremock`.
//!
//! ### Other helpers
//!
//! - Record builders: `user_record`, `tenant_record`, `test_session`.
//! - `fixtures`: the world a test starts in (a clock at the reference
//!   instant, the tenant `"t1"`, its users, their password and TOTP
//!   configurations, their login methods and their sessions), which this
//!   crate's own integration tests are written against.
//! - `AuthSessionTestExt`: the login-state methods of `AuthSession`, to
//!   plant a session in a known state.

pub mod faults;
pub mod fixtures;
pub mod mock_authn;
pub mod mock_clock;
pub mod mock_random;
pub mod mock_refresh_store;
pub mod orders;

pub mod recording_metrics;
pub mod registry_contract;
pub mod registry_double;
pub mod store_contract;
pub mod store_double;

// The crate-private parsers of device keys, for the fuzz crate.
#[cfg(feature = "device-keys")]
pub mod device_key_parsers;

// The crate-private codecs of stored rows, for the fuzz crate.
#[cfg(all(
    feature = "device",
    any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql"
    )
))]
pub mod stored_row_parsers;

// The crate-private decoders of the SPIFFE Workload API, for the fuzz crate.
#[cfg(feature = "spire")]
pub mod spire_parsers;

// The crate-private readers of the AWS STS documents, for the fuzz crate.
#[cfg(feature = "aws-sts")]
pub mod sts_parsers;

// `ResolveContext::for_test` and its setters: a device resolver's context
// for a test that has no session layer to build one.
#[cfg(feature = "device")]
mod resolve_context;

#[cfg(all(test, any(feature = "postgres", feature = "mysql")))]
pub(crate) mod sql_live;

// Every SQL store's `init_schema`, run again after a crash part-way
// through it, finishes the schema.
#[cfg(all(
    test,
    any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        all(feature = "device", feature = "mysql")
    )
))]
pub(crate) mod schema_repair;

// The keys a test writes to a live Valkey, removed when the test ends,
// also when it fails. The module's own documentation is the whole of it,
// for the reason given at `spire_agent` below.
#[cfg(feature = "valkey")]
pub mod valkey_sweep;

#[cfg(all(test, feature = "valkey"))]
pub(crate) mod valkey_cluster;
#[cfg(all(test, feature = "valkey-cache"))]
pub(crate) mod valkey_fake;
#[cfg(all(test, feature = "valkey"))]
pub(crate) mod valkey_server;

// Authz mocks are not restricted to #[cfg(test)] so that downstream crates
// can use them in their own test suites.
#[cfg(feature = "authz")]
pub mod mock_policy;

#[cfg(feature = "local-idp")]
pub mod local_idp;

// An in-process SPIRE agent serving the Workload API on a Unix socket or a
// loopback TCP port. Gated on the `spire` feature, on Unix. The module's own
// documentation is the whole of it: a doc comment here would have rustdoc
// resolve that documentation's links from this module instead.
#[cfg(all(feature = "spire", unix))]
pub mod spire_agent;

#[cfg(feature = "oauth")]
pub mod oauth_provider;

#[cfg(feature = "oauth")]
pub mod oauth_tenant;

/// A 32-byte key for tests that is not a single repeated byte, so the
/// constructors that refuse a placeholder accept it. Distinct seeds give
/// distinct keys.
pub const fn test_key(seed: u8) -> [u8; 32] {
    let mut key = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        key[i] = seed.wrapping_add(i as u8);
        i += 1;
    }
    key
}

/// The edge of a test stack: [`Edge::new`](crate::stack::Edge::new) over a
/// [`TrustedProxies`](crate::client_address::TrustedProxies) that trusts
/// nothing, so every request's client address is the peer the test router
/// gives it ([`Served::into_test_router`](crate::stack::Served::into_test_router)).
pub fn test_edge() -> crate::stack::Edge {
    crate::stack::Edge::new(crate::client_address::TrustedProxies::default())
}

/// The seed of the key [`test_sessions`] signs with and [`test_csrf`]
/// mints with: [`test_key`] of it.
pub const TEST_SESSION_KEY_SEED: u8 = 42;

/// A [`SigningKey`](crate::session::SigningKey) for tests: [`test_key`] of
/// `seed`, which is not a single repeated byte, so it is never refused.
pub fn test_signing_key(seed: u8) -> crate::session::SigningKey {
    match crate::session::SigningKey::try_from(test_key(seed)) {
        Ok(key) => key,
        Err(_) => unreachable!("test_key never answers a single repeated byte"),
    }
}

/// The [`Sessions`](crate::session::Sessions) of a test stack: over
/// `store`, held to a fresh
/// [`MemorySessionRegistry`](crate::session::MemorySessionRegistry),
/// signed with the key of [`TEST_SESSION_KEY_SEED`], and recording the
/// sessions they end nowhere, without the error line
/// [`UnrecordedSessionEnds::insecure`](crate::session::UnrecordedSessionEnds::insecure)
/// logs. The settings are the defaults; chain the `with_*` setters for
/// others.
#[cfg(any(test, feature = "memory"))]
pub fn test_sessions<St: crate::session::store::SessionStore>(
    store: St,
) -> crate::session::Sessions<St> {
    crate::session::Sessions::new(
        store,
        test_signing_key(TEST_SESSION_KEY_SEED),
        crate::session::MemorySessionRegistry::new().handle(),
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet()),
    )
}

/// The [`CsrfConfig`](crate::middleware::csrf::CsrfConfig) of a test
/// stack: the key of [`TEST_SESSION_KEY_SEED`], the default settings.
pub fn test_csrf() -> crate::middleware::csrf::CsrfConfig {
    crate::middleware::csrf::CsrfConfig::new(test_key(TEST_SESSION_KEY_SEED))
}

pub use mock_authn::{CallLog, MockFactorStore, MockIdentityStore, MockStoreError};
pub use mock_clock::{MockClock, Shift};
pub use mock_random::MockRng;
pub use mock_refresh_store::{MemoryRefreshStoreError, MemoryRefreshTokenStore};
pub use recording_metrics::RecordingMetrics;

/// The record of the Argon2 parameters each password hash and verification
/// on the current thread ran under, re-exported from `axess-factors` for a
/// suite that reaches axess-factors only through this crate.
#[cfg(feature = "testing")]
pub use axess_factors::password::recording as password_recording;

// `MockResolver` lives in the leaf `axess-identity` crate so
// adopters who depend on `axess-identity` directly (without all of
// axess-core) can still use it in their test suites. axess-core
// re-exports it here for callers that import everything from one
// place; matches the shape of the other DST mocks in this module.
pub use axess_identity::testing::MockResolver;

/// Build a ready-to-use [`User`](crate::authn::types::User) record from a
/// short label, matching the [`axess_identity::testing::user`] id helper.
///
/// `label` drives a stable UUID v5 for the user id; the same label always
/// produces the same id across the workspace, so test fixtures that
/// rebuild a user agree on its bytes. The tenant id is derived from
/// `tenant_label` via the same scheme. Other fields default to:
/// `identifier = display_name = label`,
/// `status = EntityState::Active`, `webauthn_id = None`,
/// `created_by = updated_by = UserId::system()`,
/// `created_at = updated_at =` the system clock's time.
///
/// A test stamps its records at its own clock's time with
/// [`user_record_at`].
pub fn user_record(label: &str, tenant_label: &str) -> crate::authn::types::User {
    user_record_at(
        label,
        tenant_label,
        axess_clock::Clock::now(&axess_clock::SystemClock),
    )
}

/// [`user_record`] with `created_at = updated_at = now`.
pub fn user_record_at(
    label: &str,
    tenant_label: &str,
    now: axess_clock::Timestamp,
) -> crate::authn::types::User {
    crate::authn::types::User {
        id: axess_identity::testing::user(label),
        tenant_id: axess_identity::testing::tenant(tenant_label),
        identifier: label.into(),
        display_name: label.into(),
        status: crate::authn::types::EntityState::Active,
        webauthn_id: None,
        created_by: crate::authn::ids::UserId::system(),
        created_at: now,
        updated_by: crate::authn::ids::UserId::system(),
        updated_at: now,
    }
}

/// Build a ready-to-use [`Tenant`](crate::authn::types::Tenant) record
/// from a short label, matching the [`axess_identity::testing::tenant`]
/// id helper. Mirror of [`user_record`]: stamped at the system clock's time,
/// and at a test's own with [`tenant_record_at`].
pub fn tenant_record(label: &str) -> crate::authn::types::Tenant {
    tenant_record_at(label, axess_clock::Clock::now(&axess_clock::SystemClock))
}

/// [`tenant_record`] with `created_at = updated_at = now`.
pub fn tenant_record_at(label: &str, now: axess_clock::Timestamp) -> crate::authn::types::Tenant {
    crate::authn::types::Tenant {
        id: axess_identity::testing::tenant(label),
        identifier: label.into(),
        display_name: label.into(),
        status: crate::authn::types::EntityState::Active,
        created_by: crate::authn::ids::UserId::system(),
        created_at: now,
        updated_by: crate::authn::ids::UserId::system(),
        updated_at: now,
    }
}

/// Create an `AuthSession` with a fresh session ID for use in tests.
///
/// This avoids needing access to `pub(crate)` constructors from integration tests.
/// The id, and every id the session rotates to, comes from the system RNG;
/// use [`test_session_with_rng`] for a reproducible sequence.
pub fn test_session() -> crate::session::extractor::AuthSession {
    test_session_with_rng(axess_rng::SystemRng)
}

/// [`test_session`] whose initial id and later rotations are drawn from `rng`.
pub fn test_session_with_rng(
    rng: impl axess_rng::SecureRng,
) -> crate::session::extractor::AuthSession {
    use crate::session::layer::{SessionHandle, SessionInner};
    use std::sync::Arc;

    let inner = SessionInner::detached(Arc::new(rng));
    crate::session::extractor::AuthSession::from_handle(SessionHandle::new(inner))
}

/// [`test_session`] holding `data`, as a request finds the session whose row
/// the store answered with it: for a test of what a later request reads off
/// what another step wrote (a refresh, a migration, a row of an earlier
/// release). The records the library keeps for the login itself are read as
/// they are stored, which no edit by key can leave them as.
pub fn test_session_from(
    data: crate::session::data::SessionData,
) -> crate::session::extractor::AuthSession {
    use crate::session::layer::{SessionHandle, SessionInner};
    use std::sync::Arc;

    let inner = SessionInner {
        data: data.into(),
        ..SessionInner::detached(Arc::new(axess_rng::SystemRng))
    };
    crate::session::extractor::AuthSession::from_handle(SessionHandle::new(inner))
}

/// [`test_session`] that the device subsystem has bound to `device_id`, as the
/// session layer's device resolver does for a request from that device.
#[cfg(feature = "device")]
pub fn test_session_on_device(
    device_id: crate::authn::ids::DeviceId,
) -> crate::session::extractor::AuthSession {
    let session = test_session();
    session
        .handle()
        .0
        .try_write()
        .expect("a fresh session is unshared")
        .data
        .device_id = Some(device_id);
    session
        .handle()
        .0
        .try_write()
        .expect("a fresh session is unshared")
        .data
        .device_proven = true;
    session
}

/// [`test_session_on_device`] for a device a resolver found by fingerprint
/// alone: the session carries the id and the lockout exemption ignores it.
#[cfg(feature = "device")]
pub fn test_session_on_unproven_device(
    device_id: crate::authn::ids::DeviceId,
) -> crate::session::extractor::AuthSession {
    let session = test_session();
    session
        .handle()
        .0
        .try_write()
        .expect("a fresh session is unshared")
        .data
        .device_id = Some(device_id);
    session
}

/// The login-state methods of
/// [`AuthSession`](crate::session::extractor::AuthSession), for a test that
/// plants a session in a known state: `set_authenticated`,
/// `begin_authenticating`, `advance_factor`, `advance_factor_with` and
/// `record_attempt_at`.
///
/// On `AuthSession` itself they are crate-private, so a handler cannot move
/// the login state past the authentication service's audited flow. Handler
/// code that imports this trait is doing exactly that.
pub use session_ext::AuthSessionTestExt;

mod session_ext {
    use crate::authn::factor::FactorKind;
    use crate::authn::ids::{TenantId, UserId};
    use crate::session::extractor::AuthSession;
    use axess_clock::Timestamp;
    use std::sync::Arc;

    /// Extension trait; see module-level docs for the rationale.
    pub trait AuthSessionTestExt {
        /// Force the session into [`AuthState::Authenticated`](crate::session::data::AuthState::Authenticated).
        fn set_authenticated(
            &self,
            user_id: UserId,
            tenant_id: TenantId,
            authn_time: Timestamp,
        ) -> impl std::future::Future<Output = ()> + Send;

        /// Force the session into [`AuthState::Authenticating`](crate::session::data::AuthState::Authenticating)
        /// with the given factor sequence, each kind a required step.
        fn begin_authenticating(
            &self,
            user_id: UserId,
            tenant_id: TenantId,
            method_name: Arc<str>,
            factors: Vec<FactorKind>,
        ) -> impl std::future::Future<Output = ()> + Send;

        /// Drive one factor-pipeline step from the test side,
        /// advancing the in-session `remaining` queue and transitioning
        /// to [`AuthState::Authenticated`](crate::session::data::AuthState::Authenticated)
        /// when empty.
        fn advance_factor(
            &self,
            kind: &FactorKind,
            authn_time: Timestamp,
        ) -> impl std::future::Future<Output = ()> + Send;

        /// [`advance_factor`](Self::advance_factor) recording `proof`, what
        /// the factor proved, instead of what its kind alone proves
        /// ([`FactorAssurance::for_kind`](crate::authn::assurance::FactorAssurance::for_kind)):
        /// for a test that needs a user-verified or device-bound FIDO2 step.
        fn advance_factor_with(
            &self,
            proof: crate::authn::assurance::FactorAssurance,
        ) -> impl std::future::Future<Output = ()> + Send;

        /// Stamp a failed-attempt timestamp on the session without
        /// touching the persistent lockout counter; mirrors what the
        /// factor pipeline does on credential mismatch, but
        /// addressable from a unit test.
        fn record_attempt_at(&self, now: Timestamp)
        -> impl std::future::Future<Output = ()> + Send;

        /// Mark an authenticated session as `admin`'s impersonation begun
        /// at `since`, the marker `begin_impersonation` leaves; `false`,
        /// changing nothing, when the session is not authenticated.
        fn set_impersonator(
            &self,
            admin: UserId,
            since: Timestamp,
        ) -> impl std::future::Future<Output = bool> + Send;
    }

    impl AuthSessionTestExt for AuthSession {
        async fn set_authenticated(
            &self,
            user_id: UserId,
            tenant_id: TenantId,
            authn_time: Timestamp,
        ) {
            // Fully-qualified resolves to the pub(crate) inherent
            // method on AuthSession; the trait method body runs
            // inside axess-core where the inherent is visible.
            AuthSession::set_authenticated(self, user_id, tenant_id, authn_time).await;
            let key = self.session_key().await;
            AuthSession::sign_in_recorded(self, key).await;
        }

        async fn begin_authenticating(
            &self,
            user_id: UserId,
            tenant_id: TenantId,
            method_name: Arc<str>,
            factors: Vec<FactorKind>,
        ) {
            let steps = factors
                .into_iter()
                .map(crate::authn::factor::FactorStep::Required)
                .collect();
            AuthSession::begin_authenticating(self, user_id, tenant_id, method_name, steps).await;
        }

        async fn advance_factor(&self, kind: &FactorKind, authn_time: Timestamp) {
            let proof =
                crate::authn::assurance::FactorAssurance::for_kind(kind.clone(), authn_time);
            AuthSession::advance_factor(self, proof, &[]).await;
            let key = self.session_key().await;
            AuthSession::sign_in_recorded(self, key).await;
        }

        async fn advance_factor_with(&self, proof: crate::authn::assurance::FactorAssurance) {
            AuthSession::advance_factor(self, proof, &[]).await;
            let key = self.session_key().await;
            AuthSession::sign_in_recorded(self, key).await;
        }

        async fn record_attempt_at(&self, now: Timestamp) {
            AuthSession::record_attempt_at(self, now).await;
        }

        async fn set_impersonator(&self, admin: UserId, since: Timestamp) -> bool {
            AuthSession::set_impersonator(self, admin, since).await
        }
    }
}
