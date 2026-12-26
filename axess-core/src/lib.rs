#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(
    rustdoc::broken_intra_doc_links,
    rustdoc::private_intra_doc_links,
    rustdoc::redundant_explicit_links
)]
// Opt into the nightly `doc(cfg(...))` attribute so docs.rs renders an
// "available on feature `X`" badge on every feature-gated item. The
// `#[cfg_attr(docsrs, doc(cfg(...)))]` tags below are no-ops on stable
// builds; they only activate under docs.rs's `--cfg docsrs` flag (set in
// `[package.metadata.docs.rs]`).
#![cfg_attr(docsrs, feature(doc_cfg))]
//! Core of the Axess authentication and authorization library. Most
//! applications depend on the `axess` facade instead.
//!
//! # Where types live
//!
//! Each public type has one module path, the one rustdoc shows, and the most
//! used are re-exported at the crate root as well. Either path works; the
//! module path is the stable one.
//!
//! | Concern | Module | Also at the crate root |
//! |---------|--------|------------------------|
//! | Session state | [`session`]`::*` | [`Sessions`], [`AuthSession`], [`AuthState`], [`SessionStore`], [`SigningKey`] and the other session types |
//! | Authn service / state machine | [`authn`]`::*` | [`AuthnService`], [`IdentityStore`], [`FactorStore`], [`AuthEvent`] and most authn types |
//! | Authn factor configs | [`authn::factor`]`::*` | [`TotpConfig`], [`HotpConfig`], [`PasswordConfig`] and the other configs |
//! | Authn errors | [`authn::error`]`::*` | [`AuthnError`] |
#![cfg_attr(
    feature = "authz",
    doc = "| Authz policy / decision | [`authz`]`::*` | [`AuthzStore`], [`AuthzSession`], [`PolicyStore`], [`AuthzDecision`] and the rest |"
)]
#![cfg_attr(
    not(feature = "authz"),
    doc = "| Authz policy / decision | `authz::*` | `AuthzStore`, `AuthzSession`, `PolicyStore`, `AuthzDecision` and the rest |"
)]
//! | Identity (principal, IDs) | [`principal`]`::*` (re-exports `axess-identity`) | [`TenantId`], [`UserId`], [`DeviceId`], [`SessionId`] |
//! | Clock / RNG (DST foundation) | `axess_clock::*` / `axess_rng::*` | [`Clock`], [`SecureRng`], [`SystemClock`], [`SystemRng`] |
//! | Health checks | [`health`]`::*` | [`HealthCheck`], [`HealthStatus`], [`CompositeHealthCheck`] |
//! | Authn metrics | [`metrics`]`::*` | [`MetricSinks`], [`AuthFlowMetrics`] and the other concern traits, [`NoopMetrics`] |
//! | The stack (edge, levels, gates) | [`stack`]`::*` | [`AuthStack`], [`Edge`], [`Stacked`], [`App`], [`AuthGate`], [`gate_fn`] and the other stack types |
//! | Client address | [`client_address`]`::*` | [`ClientAddress`], [`TrustedProxies`], [`CidrParseError`], [`Ipv6Grouping`] |
#![cfg_attr(
    all(feature = "request-id", feature = "trace-context"),
    doc = "| Middleware (CSRF, rate-limit, request-id, trace context) | [`middleware`]`::*` | [`RateLimiter`], [`RateLimitConfig`] and the login limit; [`RequestIdConfig`] + [`AssignedRequestId`] (feature-gated); [`TraceContextConfig`] + [`Traceparent`] (feature-gated) |"
)]
#![cfg_attr(
    all(feature = "request-id", not(feature = "trace-context")),
    doc = "| Middleware (CSRF, rate-limit, request-id, trace context) | [`middleware`]`::*` | [`RateLimiter`], [`RateLimitConfig`] and the login limit; [`RequestIdConfig`] + [`AssignedRequestId`] (feature-gated); `TraceContextConfig` + `Traceparent` (feature-gated) |"
)]
#![cfg_attr(
    all(not(feature = "request-id"), feature = "trace-context"),
    doc = "| Middleware (CSRF, rate-limit, request-id, trace context) | [`middleware`]`::*` | [`RateLimiter`], [`RateLimitConfig`] and the login limit; `RequestIdConfig` + `AssignedRequestId` (feature-gated); [`TraceContextConfig`] + [`Traceparent`] (feature-gated) |"
)]
#![cfg_attr(
    all(not(feature = "request-id"), not(feature = "trace-context")),
    doc = "| Middleware (CSRF, rate-limit, request-id, trace context) | [`middleware`]`::*` | [`RateLimiter`], [`RateLimitConfig`] and the login limit; `RequestIdConfig` + `AssignedRequestId` (feature-gated); `TraceContextConfig` + `Traceparent` (feature-gated) |"
)]
#![cfg_attr(
    feature = "testing",
    doc = "| Test fixtures | [`testing`]`::*` (gated `cfg(any(test, feature = \"testing\"))`) | [`MockClock`], [`MockRng`], [`MockIdentityStore`], ... |"
)]
#![cfg_attr(
    not(feature = "testing"),
    doc = "| Test fixtures | `testing::*` (gated `cfg(any(test, feature = \"testing\"))`) | `MockClock`, `MockRng`, `MockIdentityStore`, ... |"
)]
//! | Authorization macros (`macro_rules!`, feature `authz`) | the crate root | `require_authz!`, `route_gate!` |
//!
//! # Feature flags
//!
//! Every feature of the crate has a row. There is no umbrella over all of
//! them: the session backends are alternatives, so a deployment picks one and
//! adds the capabilities it uses.
//!
//! | Feature | What it enables |
//! |---------|----------------|
//! | `authz` | Cedar Policy authorization (RBAC + ABAC + ReBAC). **On by default.** |
#![cfg_attr(
    feature = "device",
    doc = "| `device` | First-class [`device::Device`] identity with three-stage assurance ladder (`Unknown` → `Seen` → `Trusted`, plus terminal `Revoked`), per-tenant fingerprint pepper, refresh-family cascade, retention sweep, and `CachedDeviceStore` decorator. **On by default.** Pair with `sqlite` / `postgres` / `mysql` / `valkey` for persistent backends (the device stores, listed under the table). See [`device`] and [`docs/identity/device.md`](https://github.com/GnomesOfZurich/axess/blob/main/docs/identity/device.md). |"
)]
#![cfg_attr(
    not(feature = "device"),
    doc = "| `device` | First-class `device::Device` identity with three-stage assurance ladder (`Unknown` → `Seen` → `Trusted`, plus terminal `Revoked`), per-tenant fingerprint pepper, refresh-family cascade, retention sweep, and `CachedDeviceStore` decorator. **On by default.** Pair with `sqlite` / `postgres` / `mysql` / `valkey` for persistent backends (the device stores, listed under the table). See `device` and [`docs/identity/device.md`](https://github.com/GnomesOfZurich/axess/blob/main/docs/identity/device.md). |"
)]
//! | `device-keys` | Device keys: sessions and devices held to a key the client cannot export ([`device_key`]). Pulls `axess-factors/key-proof` and needs a `jwt-*` backend beside it. |
//! | `default-error-response` | Built-in `IntoResponse` mapping for [`AuthnError`] (on by default). Disable to ship your own HTTP mapping; see [`authn::error`] for the recommended status-code table. |
//! | `serde` | `serde` implementations on the typed ids, forwarded to `axess-identity`. **On by default.** |
//! | `rkyv` | `rkyv` implementations on the typed ids, forwarded to `axess-identity`, and on the stored audit types, the client address's source among them. |
//! | `sqlx` | `sqlx` implementations on the typed ids, forwarded to `axess-identity`. The SQL backends below switch it on. |
//! | `memory` | In-memory session store and registry (`MemorySessionStore`, `MemorySessionRegistry`). Dev/test only, not in default features. Production builds without this flag cannot import these types. |
#![cfg_attr(
    feature = "testing",
    doc = "| `testing` | Test doubles and fixtures: [`testing`], with the mock stores, `MockClock` and `MockRng`. Implies `memory`. A release build with it on is refused unless `allow-testing-in-release` is on too. |"
)]
#![cfg_attr(
    not(feature = "testing"),
    doc = "| `testing` | Test doubles and fixtures: `testing`, with the mock stores, `MockClock` and `MockRng`. Implies `memory`. A release build with it on is refused unless `allow-testing-in-release` is on too. |"
)]
//! | `allow-testing-in-release` | The named opt-out for the release-build guard on `testing`: for a benchmark, or a test run in release mode. |
//! | `sqlite` | SQLite session store with AES-256-GCM encryption. |
//! | `sqlite-unbundled` | The `sqlite` stores linked to the system's SQLite library instead of the source sqlx bundles. Enable it in place of `sqlite`. |
//! | `postgres` | PostgreSQL session store with AES-256-GCM encryption. |
//! | `mysql` | MySQL / MariaDB session store with AES-256-GCM encryption. |
//! | `valkey` | Valkey/Redis session store and registry with optional encryption. |
//! | `valkey-cache` | Valkey-backed Cedar entity cache shared across replicas, in place of the in-process `EntityCache`. Implies `authz` and `valkey`. |
//! | `audit-archive-fs` | `FilesystemAuditArchiver`, a reference `AuditArchiver` that appends JSONL records under a directory. |
//! | `fido2` | FIDO2/WebAuthn passkey authentication. |
//! | `oauth` | OAuth 2.0 / OIDC (AuthCode+PKCE, Client Credentials, Device Code). |
//! | `fapi` | An alias for `oauth`, which carries the FAPI 2.0 client profile and both halves of DPoP. |
//! | `social` | Plain OAuth 2.0 user login, whose security model is weaker than OIDC's; see `axess_factors::social`. |
//! | `ldap` | LDAP bind authentication (Active Directory, OpenLDAP). |
//! | `jwt` | JWT verification primitives (`JwtVerifier`) and the `WorkloadResolver` for workload identity from a non-SPIFFE issuer. Enable exactly one of `jwt-aws-lc` and `jwt-rust-crypto` beside it. |
//! | `jwt-aws-lc` | `jwt`, verifying with aws-lc-rs: FIPS-capable, needs a C toolchain. |
//! | `jwt-rust-crypto` | `jwt`, verifying with RustCrypto: pure Rust. |
//! | `jwt-svid` | Inbound SPIFFE JWT-SVID workload resolver. Implies `jwt`. |
//! | `bearer` | Routes that workloads call with a bearer JWT: `AuthStack::bearer_tokens` with the bearer-token check of `axess_factors::bearer`, the `BearerWorkload` extractor and `RateLimiter::by_bearer_workload`. Implies `jwt`. |
#![cfg_attr(
    feature = "mtls",
    doc = "| `mtls` | Inbound mTLS / X.509-SVID workload resolver, and the client certificate chain on the edge (`peer_certificates`, `supplied_certificates`, [`PeerCertificates`]). |"
)]
#![cfg_attr(
    not(feature = "mtls"),
    doc = "| `mtls` | Inbound mTLS / X.509-SVID workload resolver, and the client certificate chain on the edge (`peer_certificates`, `supplied_certificates`, `PeerCertificates`). |"
)]
//! | `outbound-mtls` | An mTLS client identity presented to downstream services, and the rustls provider its configurations take (`tls::default_provider`). |
//! | `outbound-oauth` | OAuth client-credential flows to downstream services. |
//! | `bundled-roots` | The bundled web roots as a choice of trust anchors for the HTTP clients (`axess_factors::egress::TrustAnchors::bundled`), beside the operating system's store, the default. |
//! | `workload-id` | Umbrella over `jwt`, `jwt-svid`, `mtls`, `outbound-oauth` and `outbound-mtls`. |
#![cfg_attr(
    feature = "spire",
    doc = "| `spire` | SPIFFE Workload API client for a local SPIRE agent: [`workload::spire`]. Fetches X.509 and JWT SVIDs and trust bundles and keeps them current on the injected clock. |"
)]
#![cfg_attr(
    not(feature = "spire"),
    doc = "| `spire` | SPIFFE Workload API client for a local SPIRE agent: `workload::spire`. Fetches X.509 and JWT SVIDs and trust bundles and keeps them current on the injected clock. |"
)]
//! | `aws-sts` | A federated workload identity exchanged for AWS credentials. |
//! | `gcp-wif` | A federated workload identity exchanged for GCP credentials. |
//! | `azure-fic` | A federated workload identity exchanged for Azure credentials. |
//! | `cloud-sts` | Umbrella over `aws-sts`, `gcp-wif` and `azure-fic`. |
//! | `local-idp` | In-process IdP that mints workload JWTs against a key store, for tests and on-host issuance. |
//! | `local-idp-rsa` | RSA keys for the local IdP; compiles `rsa`. `local-idp` alone has ES256 and ES384 keys and no `rsa` crate. |
//! | `delegated-stored` | On-behalf-of access with a persisted refresh token (authorization code with PKCE). |
//! | `delegated-stored-encrypted` | `delegated-stored`, with a decorator that encrypts any delegated-credential store at rest (AES-256-GCM). |
//! | `delegated-exchange` | On-behalf-of access by RFC 8693 token exchange, per request. |
//! | `delegated` | Umbrella over the three `delegated-*` features. |
//! | `request-id` | Request ids on every request the edge serves (`X-Request-Id` by default). |
//! | `accept-client-id` | With `request-id`: a valid request id the client sent is kept, where otherwise every request gets one the server generated. |
//! | `trace-context` | W3C Trace Context (`traceparent`) on every request the edge serves. |
#![cfg_attr(
    feature = "service-secret",
    doc = "| `service-secret` | Shared-secret check for machine callers that cannot hold a key: [`middleware::service_secret`], applied by `AuthStack::service_secrets`. The weakest machine credential; prefer `jwt` or `mtls`. |"
)]
#![cfg_attr(
    not(feature = "service-secret"),
    doc = "| `service-secret` | Shared-secret check for machine callers that cannot hold a key: `middleware::service_secret`, applied by `AuthStack::service_secrets`. The weakest machine credential; prefer `jwt` or `mtls`. |"
)]
//! | `ws` | WebSocket helpers: a connection wrapper that closes on session revocation. |
//!
//! The device stores, each with `device` and its backend's feature:
//!
#![cfg_attr(
    all(
        feature = "device",
        any(feature = "sqlite", feature = "sqlite-unbundled")
    ),
    doc = "- [`SqliteDeviceStore`] (`sqlite` or `sqlite-unbundled`);"
)]
#![cfg_attr(
    not(all(
        feature = "device",
        any(feature = "sqlite", feature = "sqlite-unbundled")
    )),
    doc = "- `SqliteDeviceStore` (`sqlite` or `sqlite-unbundled`);"
)]
#![cfg_attr(
    all(feature = "device", feature = "postgres"),
    doc = "- [`PostgresDeviceStore`] (`postgres`);"
)]
#![cfg_attr(
    not(all(feature = "device", feature = "postgres")),
    doc = "- `PostgresDeviceStore` (`postgres`);"
)]
#![cfg_attr(
    all(feature = "device", feature = "mysql"),
    doc = "- [`MysqlDeviceStore`] (`mysql`);"
)]
#![cfg_attr(
    not(all(feature = "device", feature = "mysql")),
    doc = "- `MysqlDeviceStore` (`mysql`);"
)]
#![cfg_attr(
    all(feature = "device", feature = "valkey"),
    doc = "- [`ValkeyDeviceStore`] (`valkey`)."
)]
#![cfg_attr(
    not(all(feature = "device", feature = "valkey")),
    doc = "- `ValkeyDeviceStore` (`valkey`)."
)]

// The `testing` feature compiles deterministic clocks and random sources and
// constructors that skip key checks. A release build that links it ships
// those in a production binary, and cargo feature unification lets any one
// dependent switch it on for the whole build, so the build refuses by name.
// `allow-testing-in-release` is the named opt-out for a build that means it.
#[cfg(all(
    feature = "testing",
    not(debug_assertions),
    not(feature = "allow-testing-in-release")
))]
compile_error!(
    "the `testing` feature of axess-core is enabled in a release build; it ships test doubles in a \
     production binary. Remove the feature from the release build, or enable \
     `allow-testing-in-release` to keep it on purpose."
);

// ── Session layer ──────────────────────────────────────────────────────────────

pub mod session;

pub use session::{
    Admission, AuthFlow, AuthSession, AuthState, BindingRequest, ConditionalUpdate, CutOff,
    Impersonation, MoveOutcome, ReadOnlySession, RefreshError, RefreshToken, RefreshTokenConfig,
    RefreshTokenStore, RegisterOutcome, RevocationError, SESSION_KEY_DOMAIN, SameSite,
    SessionBinding, SessionConfig, SessionConfigBuilder, SessionData, SessionId, SessionKey,
    SessionKeyError, SessionKeyPrefix, SessionRegistry, SessionRegistryAdapter,
    SessionRegistryHandle, SessionRevoker, SessionStore, Sessions, SigningKey, SigningKeyError,
    StandOutcome, UserAgentBinding,
};
#[cfg(any(test, feature = "memory"))]
pub use session::{MemorySessionRegistry, MemorySessionStore};

// ── Authentication ─────────────────────────────────────────────────────────────

pub mod authn;

// ── Device identity ───────────────────────────────────────────────────────────
//
// First-class subsystem (typed `Device` aggregate, three-stage assurance
// ladder, retention sweep, refresh-family cascade, PII tokenisation) rather
// than an authn-flow submodule. Legacy `axess_core::authn::Device*` paths
// continue to resolve via the re-export shim in `authn.rs`.
#[cfg(feature = "device")]
#[cfg_attr(docsrs, doc(cfg(feature = "device")))]
pub mod device;

pub use authn::{
    ActiveSessionsError, Actor, AuditContext, AuditOutcome, AuditQuery, AuditTrail, AuthEvent,
    AuthEventBuilder, AuthEventStatus, AuthEventType, AuthFailureReason, AuthMethod, AuthnBackend,
    AuthnError, AuthnScope, AuthnService, AuthnServiceBuilder, BreachCheckError,
    BreachCheckUnavailable, BreachedPasswordCheck, ChosenPasswordError, CounterUnavailable,
    DeviceId, EmailOtpConfig, EntityState, EventQueryFilter, FactorConfig, FactorCredential,
    FactorKind, FactorOutcome, FactorSecret, FactorStep, FactorStore, FactorTemplate,
    FederatedProvider, Fido2Config, Fido2CredentialClaim, HotpConfig, IdentityAdmin,
    IdentityAuthnLog, IdentityLookup, IdentityPasswordHistory, IdentityPasswordReset,
    IdentityStore, IpPolicy, LdapBindFactorConfig, LockoutPolicy, LockoutPolicyError, LoginOutcome,
    NewPasswordError, NoSessionRegistryError, NoopAuthnLog, OtpAlgorithm, PasswordConfig,
    PasswordRules, PrepareOutcome, ProvisioningError, RequestAudit, RequestAuthnService,
    ResolvedFactor, SealedFactorSecret, SessionUnverified, SessionValidator, SignupOutcome,
    SignupVerification, StatusCause, StatusDetail, Tenant, TenantBootstrap, TenantId, Throttle,
    ThrottleKey, ThrottleState, ThrottleSubject, TotpConfig, UnreadableReason, UnreadableRows,
    User, UserId, ZeroizedString, create_tenant, default_catalog,
};

// ── Federation; external-IdP adapters ───────────────────────────────────────
//
// External-IdP surface collected here: OAuth/OIDC, JWT, mTLS, LDAP, FIDO2,
// PKCE, back-/front-channel logout, federation adapters (K8s SA / GitHub
// Actions / generic OAuth-RS). Each submodule gated on its own per-feature
// flag.
pub mod federation;

// ── Authorization ──────────────────────────────────────────────────

#[cfg(feature = "authz")]
#[cfg_attr(docsrs, doc(cfg(feature = "authz")))]
pub mod authz;

pub mod client_address;

pub mod stack;

#[cfg(feature = "authz")]
#[cfg_attr(docsrs, doc(cfg(feature = "authz")))]
pub use authz::{
    AuthzDecision, AuthzDenied, AuthzEntityProvider, AuthzError, AuthzRefusal, AuthzSession,
    AuthzStore, AuthzUndecided, BuildRequestContext, NoContext, PolicyEvaluator, PolicyStore,
    ProviderError, StandardRequestContext, make_action_uid, make_entity_uid,
};

// Ungated, unlike the Cedar context above: a rate limiter needs the client
// address and should not compile a policy engine to get it.
pub use client_address::{CidrParseError, ClientAddress, Ipv6Grouping, TrustedProxies};

pub use stack::{
    App, AuthGate, AuthStack, Edge, EdgeAssembly, GateFn, GateState, HandlerGates, IpPeer,
    MethodGates, PathGate, Peer, RouterGates, Served, Sessionless, StackError, Stacked, UnixPeer,
    gate_fn, gate_fn_with_state, gate_kind,
};
#[cfg(feature = "mtls")]
#[cfg_attr(docsrs, doc(cfg(feature = "mtls")))]
pub use stack::{Certificates, CertifiedPeer, PeerCertificates};

// ── Storage backends (re-exports from session::storage) ────────────────────────
//
// Pluggable storage backends for [`SessionStore`] and authentication state.
// The actual modules live under [`session::storage`]; kept there because
// every backend implements `SessionStore` and/or `SessionRegistry`, both
// session-domain traits. The flat re-exports below preserve the historical
// public API (`axess_core::SqliteSessionStore`, etc.) so downstream code
// importing those types is unaffected by the layout cleanup.

// `in_memory_backend` is gated behind `cfg(any(test, feature = "testing"))`
// in `session.rs`; the re-export must match or non-testing builds fail
// (E0432: unresolved import).
#[cfg(any(test, feature = "testing"))]
pub use session::storage::in_memory_backend::InMemoryBackend;

#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "sqlite", feature = "sqlite-unbundled")))
)]
pub use session::storage::sqlite::SqliteSessionStore;

#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub use session::storage::postgres::{PostgresSessionStore, PostgresStoreError};

#[cfg(feature = "mysql")]
#[cfg_attr(docsrs, doc(cfg(feature = "mysql")))]
pub use session::storage::mysql::{MysqlSessionStore, MysqlStoreError};

#[cfg(feature = "valkey")]
#[cfg_attr(docsrs, doc(cfg(feature = "valkey")))]
pub use session::storage::valkey::{ValkeySessionRegistry, ValkeySessionStore, ValkeyStoreError};

#[cfg(feature = "ldap")]
#[cfg_attr(docsrs, doc(cfg(feature = "ldap")))]
pub use axess_factors::ldap::{
    LdapBindResult, LdapError, LdapGroupSearch, LdapProvider, LdapProviderConfig,
};

/// Test double for [`LdapProvider`]; compiled under `cfg(test)` or the
/// `testing` feature only.
#[cfg(all(feature = "ldap", any(test, feature = "testing")))]
pub use axess_factors::ldap::MockLdapProvider;

/// A [`BreachedPasswordCheck`] that never answers, for tests of an outage;
/// compiled under `cfg(test)` or the `testing` feature only.
#[cfg(any(test, feature = "testing"))]
pub use axess_factors::BreachCheckOutage;
/// A [`BreachedPasswordCheck`] over a fixed deny-list.
pub use axess_factors::BreachedPasswordList;

#[cfg(feature = "oauth")]
#[cfg_attr(docsrs, doc(cfg(feature = "oauth")))]
pub use axess_factors::oauth::{
    AuthUrlResult, DpopAlgorithm, DpopKey, DpopProof, DpopSigner, JarmResponse, OAuthClaims,
    OAuthError, OAuthLoginOptions, OAuthProvider, OAuthProviderBuilder, OAuthProviderConfig,
    ResponseMode, StoredDpopKeyError, UserInfoClaims, spawn_jwks_refresh,
};

/// The `private_key_jwt` signer for
/// [`OAuthProviderBuilder::with_private_key_jwt`], the stored shape of its
/// settings, and why one could not be built.
#[cfg(feature = "oauth")]
#[cfg_attr(docsrs, doc(cfg(feature = "oauth")))]
pub use axess_factors::client_assertion::{
    ClientAssertionError, ClientAssertionSigner, SignerSpec,
};

#[cfg(all(feature = "oauth", any(test, feature = "testing")))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "oauth", feature = "testing"))))]
pub use axess_factors::oauth::MockOAuthProvider;

#[cfg(feature = "oauth")]
#[cfg_attr(docsrs, doc(cfg(feature = "oauth")))]
pub use axess_factors::oauth::{FapiConfig, ParResponse, SenderConstraint};

#[cfg(feature = "device")]
#[cfg_attr(docsrs, doc(cfg(feature = "device")))]
pub use device::{
    AttestationClass, BindingsUpdate, BoundDevice, CachedDeviceStore, DefaultFingerprintExtractor,
    Device, DeviceBinding, DeviceCookieConfig, DeviceEventSink, DeviceFingerprintExtractor,
    DeviceLifecycleService, DevicePiiCategory, DevicePiiMapping, DevicePiiResolver, DevicePiiStore,
    DeviceRequest, DeviceResolver, DeviceStore, DeviceToken, DeviceTrustLevel, FingerprintHash,
    LifecycleDeviceResolver, LifecycleResolveError, MemoryDevicePiiStore,
    MemoryDevicePiiStoreError, MemoryDeviceStore, MemoryDeviceStoreError, NoopDeviceEventSink,
    NoopDeviceResolver, OwnerClaim, PiiToken, PresentedDevice, ProvenDevice, REDACTED_PLACEHOLDER,
    RedactedResolver, ResolveContext, ResolvedDevice, ResolvedOrKept, SweepConfig,
    SweepConfigBuilder, SweepConfigError, SweepCounts, TenantLookup, TenantPepperResolver,
    TenantSource, TrustTransition, UserDevice, cascade_revoke_by_refresh_family_and_tokens,
    cascade_revoke_devices,
};

#[cfg(feature = "device")]
#[cfg_attr(docsrs, doc(cfg(feature = "device")))]
pub use device::{CascadingRefreshStore, RevokeDeviceError, revoke_device};

#[cfg(feature = "device")]
#[cfg_attr(docsrs, doc(cfg(feature = "device")))]
pub use authn::service::{
    StepUpPolicy, StepUpPolicyBuilder, decide_step_up_for_optional, decide_step_up_for_user,
};

#[cfg(all(
    feature = "device",
    any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql"
    )
))]
pub use device::storage::SqlDeviceStoreError;

#[cfg(all(
    feature = "device",
    any(feature = "sqlite", feature = "sqlite-unbundled")
))]
pub use device::storage::SqliteDeviceStore;

#[cfg(all(feature = "device", feature = "postgres"))]
pub use device::storage::PostgresDeviceStore;

#[cfg(all(feature = "device", feature = "mysql"))]
pub use device::storage::MysqlDeviceStore;

#[cfg(all(feature = "device", feature = "valkey"))]
pub use device::storage::{ValkeyDeviceStore, ValkeyDeviceStoreError};

// ── Principal abstraction ────────────────────────────────────────────

pub mod device_key;

// No outer doc comment: with one, rustdoc resolves the links of the module's
// own `//!` docs in this scope and not in the module's.
#[cfg(any(
    feature = "jwt",
    feature = "oauth",
    feature = "outbound-oauth",
    feature = "local-idp",
    feature = "device-keys"
))]
pub mod replay;

pub mod principal;

pub mod workload;

#[cfg(any(
    feature = "outbound-mtls",
    feature = "oauth",
    feature = "social",
    feature = "outbound-oauth",
    feature = "ldap",
    feature = "aws-sts",
    feature = "azure-fic",
    feature = "gcp-wif"
))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(
        feature = "outbound-mtls",
        feature = "oauth",
        feature = "social",
        feature = "outbound-oauth",
        feature = "ldap",
        feature = "aws-sts",
        feature = "azure-fic",
        feature = "gcp-wif"
    )))
)]
pub mod tls;

#[cfg(any(feature = "delegated-stored", feature = "delegated-exchange"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "delegated-stored", feature = "delegated-exchange")))
)]
pub mod delegated;

pub use principal::{
    AuthHumanPrincipal, AuthPrincipal, AuthWorkloadPrincipal, CliResolver, CliResolverBuilder,
    HeadersOnly, HumanPrincipal, IdentityError, Issuer, NeedsCertificates, Presented, Principal,
    PrincipalRejection, PrincipalResolver, SessionPrincipals, SessionResolver, TrustDomain,
    WorkloadId, WorkloadIdComponents, WorkloadPrincipal, WorkloadSteps,
};

#[cfg(feature = "authz")]
#[cfg_attr(docsrs, doc(cfg(feature = "authz")))]
pub use principal::ToCedarEntity;

// ── Shared store abstraction ───────────────────────────────────────────────────

pub mod store;

// ── Top-level utilities ────────────────────────────────────────────────────────

/// HTTP cookie parsing helpers (`extract_named_cookie` + caps).
/// Re-exported from [`session::cookies`]; lives next to the session
/// middleware that is its primary consumer.
pub use session::cookies;
pub mod blocking;
pub mod health;
/// HMAC helpers used by the session-layer signing + CSRF middleware.
/// Re-exported from [`session::hmac`]; lives next to the session
/// middleware that is its primary consumer.
pub use session::hmac;
#[cfg(feature = "local-idp")]
#[cfg_attr(docsrs, doc(cfg(feature = "local-idp")))]
pub mod local_idp;
pub mod metrics;

pub mod reload;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod validation;

pub mod profile;

pub(crate) mod aead;
pub(crate) mod length_prefix;

pub(crate) mod logged_route;

pub(crate) mod locked;

pub(crate) mod unavailable;
#[cfg(feature = "valkey")]
pub(crate) mod valkey_once;
#[cfg(feature = "valkey")]
pub(crate) mod valkey_scan;

#[cfg(any(
    feature = "delegated-exchange",
    feature = "delegated-stored",
    feature = "aws-sts",
    feature = "azure-fic",
    feature = "gcp-wif"
))]
pub(crate) mod outbound_http;
#[cfg(any(
    feature = "delegated-exchange",
    feature = "delegated-stored",
    feature = "aws-sts",
    feature = "azure-fic",
    feature = "gcp-wif"
))]
pub use outbound_http::ClientBuildError;

pub use axess_clock::{
    Clock, FixedClock, SignedDuration, SystemClock, TimeError, Timestamp, Until, UtcDate,
};
pub use axess_rng::{SecureRng, SystemRng};
pub use health::{CompositeHealthCheck, CompositeStatus, HealthCheck, HealthStatus};
pub use metrics::{
    AuditMetrics, AuthFlowMetrics, AuthzCacheMetrics, AxessMetrics, CsrfRefusal, DeviceKeyMetrics,
    FactorMetrics, MetricSinks, NoopMetrics, ProviderCategory, ProviderRegistryMetrics,
    RequestGuardMetrics, RotationMetrics, SessionMetrics,
};

#[cfg(any(test, feature = "testing"))]
pub use testing::{
    MemoryRefreshStoreError, MemoryRefreshTokenStore, MockClock, MockFactorStore,
    MockIdentityStore, MockResolver, MockRng,
};

#[cfg(all(feature = "authz", any(test, feature = "testing")))]
pub use testing::mock_policy::{MockEntityProvider, MockPolicyEvaluator};

// ── Middleware ─────────────────────────────────────────────────────────────────

pub mod middleware;

#[cfg(feature = "request-id")]
#[cfg_attr(docsrs, doc(cfg(feature = "request-id")))]
pub use middleware::request_id::{AssignedRequestId, RequestIdConfig};

#[cfg(feature = "trace-context")]
#[cfg_attr(docsrs, doc(cfg(feature = "trace-context")))]
pub use middleware::trace_context::{TraceContextConfig, Traceparent};

pub use middleware::ratelimit::{
    KeyRequest, LimitedLogin, LimitedLoginRejection, LoginHandlers, LoginIdentified,
    LoginKeyRequest, RateLimitConfig, RateLimitConfigBuilder, RateLimited, RateLimiter, Then,
    limit_key,
};

pub mod request_target;
pub use request_target::RequestHost;

// ── Authorization macros ───────────────────────────────────────────────────────

// `require_authz!` and `route_gate!`, exported at the crate root.
mod macros;

/// What `route_gate!` expands to; not part of the stable API. A declarative
/// macro expands in the caller's crate, so these are public, and each checks
/// for itself what the macro checks at compile time.
#[doc(hidden)]
pub mod __private {
    pub use crate::stack::{GatedArm, assert_placeholders_in_path, route_gated};
}

// ── Re-export axum and tracing for macro hygiene ────────────────────────────────

#[doc(hidden)]
pub use axum;
#[doc(hidden)]
pub use tracing;
