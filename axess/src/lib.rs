//! The public API of axess: authentication and authorization for Axum.
//!
//! Import from the namespaces (`axess::session`, `axess::authn`,
//! `axess::authz`, `axess::backends`, `axess::workload`, `axess::delegated`,
//! `axess::local_idp`). The root re-exports the most used types: the stack,
//! `Sessions` and the session types, `AuthzStore`, the gates and their
//! macros, rate limiting, metrics and health checks, and the DST primitives
//! `Clock` / `SecureRng`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

// The `testing` feature compiles the test doubles of every crate beneath
// this facade. A release build that links it ships those in a production
// binary, and cargo feature unification lets any one dependent switch it on
// for the whole build, so the build refuses by name.
// `allow-testing-in-release` is the named opt-out for a build that means
// it. Every crate with a `testing` feature carries this gate
// (scripts/check-testing-gates.sh).
#[cfg(all(
    feature = "testing",
    not(debug_assertions),
    not(feature = "allow-testing-in-release")
))]
compile_error!(
    "the `testing` feature of axess is enabled in a release build; it ships test doubles in a \
     production binary. Remove the feature from the release build, or enable \
     `allow-testing-in-release` to keep it on purpose."
);

#[cfg(feature = "testing")]
#[cfg_attr(docsrs, doc(cfg(feature = "testing")))]
pub mod testing;

// Session layer. Kept at the root because `Sessions` and the core
// session types are common facade entry points.
pub use axess_core::{
    Admission, AuthFlow, AuthSession, AuthState, BindingRequest, ConditionalUpdate, CutOff,
    Impersonation, MoveOutcome, ReadOnlySession, RegisterOutcome, RevocationError,
    SESSION_KEY_DOMAIN, SameSite, SessionBinding, SessionConfig, SessionConfigBuilder, SessionData,
    SessionId, SessionKey, SessionKeyError, SessionKeyPrefix, SessionRegistry,
    SessionRegistryAdapter, SessionRegistryHandle, SessionRevoker, SessionStore, Sessions,
    SigningKey, SigningKeyError, StandOutcome, UserAgentBinding,
};
#[cfg(feature = "memory")]
pub use axess_core::{MemorySessionRegistry, MemorySessionStore};

// The principals a session assembly's `sessions(..)` takes: the session
// step, and the workload steps it may add.
pub use axess_core::principal::{
    HeadersOnly, NeedsCertificates, Presented, SessionPrincipals, WorkloadSteps,
};

pub mod principal;

/// Session sub-module re-exports (crypto, refresh tokens, etc.).
pub mod session {
    pub use axess_core::session::LegacyBlobs;
    // What an application compares a stored `SessionData::version` with.
    pub use axess_core::session::data::SESSION_DATA_VERSION;
    // Whether a `Sessions` has a device resolver, which a session assembly
    // held to device keys asks for.
    #[cfg(feature = "device")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device")))]
    pub use axess_core::session::Devices;
    pub use axess_core::session::NoDevices;
    // The refresh-token entry points: `issue_refresh_token`, `Refresh` (the
    // one refresh, with its tenant, status, device and binding checks) and
    // `revoke_refresh_token`. Wrap the store in `device::CascadingRefreshStore`
    // so a reused rotated-out token revokes the family's devices as well. A
    // glob, so a new public item is exported without a second edit.
    pub use axess_core::session::refresh::*;
    #[cfg(any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey"
    ))]
    pub use axess_core::session::{CryptoError, RowResealReport, SessionCrypto};
    pub use axess_core::session::{
        CycleOutcome, DeviceTokenRevocation, PreviousPepper, PreviousSigningKeyError, RefreshToken,
        RefreshTokenConfig, RefreshTokenStore, RotationOutcome, WeakKeyError,
    };
    // How many records of its sessions' moves a registry keeps for one user:
    // the bound a registry of your own keeps too. `MissedNotice` is what a
    // cut-off answers when it could not tell the ended sessions' watchers.
    pub use axess_core::session::{MAX_MOVE_RECORDS_PER_USER, MissedNotice};
    // The session layer's audit sink: what every `Sessions` constructor
    // takes (`AuthnService::session_end_audit` is the stock implementation,
    // `UnrecordedSessionEnds` the named opt-out) and what a sink of your own
    // is told about each session the layer ends. `EndingClaim` is the mark
    // the layer leaves on a stored session while it ends it
    // (`SessionData::ending`).
    pub use axess_core::session::{
        EndingClaim, LayerSessionEnded, SessionEndAudit, SessionEndReason, UnrecordedSessionEnds,
    };
    // What `Sessions::with_unknown_liveness` takes, and the session a sign-out
    // could not end, which `end_unchecked_session` takes.
    pub use axess_core::session::{UncheckedSession, UnknownLiveness};
    // What `AuthSession::set_pending_workflow` takes and
    // `AuthState::PendingWorkflow` holds.
    pub use axess_core::session::{WorkflowKind, WorkflowState};
}

pub mod store;

/// Where password hashing runs: [`KdfExecutor`](blocking::KdfExecutor) and its
/// error.
pub mod blocking {
    pub use axess_core::blocking::*;
}

/// Authentication namespace. Prefer `axess::authn::*` in new code.
///
/// The audit archive is here too: the [`AuditArchiver`](crate::authn::AuditArchiver)
/// trait, the [`AuditRetentionLoop`](crate::authn::AuditRetentionLoop) that moves
/// audit rows from the hot table to it, and, with `audit-archive-fs`, the
/// filesystem-backed reference archiver:
///
/// ```
/// # #[cfg(feature = "audit-archive-fs")]
/// # fn main() {
/// use axess::authn::{AuditArchiver, FilesystemArchiveError, FilesystemAuditArchiver};
///
/// fn archives<A: AuditArchiver<Error = FilesystemArchiveError>>(archiver: &A) -> &A {
///     archiver
/// }
///
/// let archiver = FilesystemAuditArchiver::new("/var/lib/axess/audit");
/// assert_eq!(archives(&archiver).root(), std::path::Path::new("/var/lib/axess/audit"));
/// # }
/// # #[cfg(not(feature = "audit-archive-fs"))]
/// # fn main() {}
/// ```
pub mod authn {
    // What each factor of a session proved, and the step-up a refusal
    // names: `StepUp` parses the `step_up` field of a `step_up_required`
    // answer for `RequestAuthnService::begin_step_up_for`.
    pub use axess_core::authn::assurance::{
        CredentialBinding, FactorAssurance, StepUp, StepUpParseError,
    };
    pub use axess_core::authn::event::IpSource;
    pub use axess_core::authn::factor_secret::{
        FactorSecretBinding, FactorSecretCipher, FactorSecretError, OpenedSecret,
    };
    /// The reason on the failed `SignupCompleted` audit row written when the
    /// session of a signup being completed could not be registered.
    pub use axess_core::authn::service::SIGNUP_SESSION_NOT_REGISTERED_REASON;
    /// Changing a provider on a running service: the change and why one is
    /// refused, and the source a follower builds providers from. Re-exports
    /// [`axess_core::authn::service::provider_reload`].
    #[cfg(any(feature = "oauth", feature = "fido2", feature = "ldap"))]
    #[cfg_attr(
        docsrs,
        doc(cfg(any(feature = "oauth", feature = "fido2", feature = "ldap")))
    )]
    pub use axess_core::authn::service::provider_reload;
    /// What `RequestAuthnService::invalidate_other_sessions` reports when
    /// it did not leave the kept session as the user's only one, and the
    /// reasons on its failed audit rows.
    pub use axess_core::authn::service::{
        OTHER_SESSIONS_NOT_ENDED_REASON, OtherSessionsError, REFRESH_TOKENS_NOT_REVOKED_REASON,
    };
    // The analytics stream beside the audit record: the log that hands each
    // event on, its worker, and what an application's sink implements.
    pub use axess_core::authn::{
        AnalyticsClosed, AnalyticsWorker, AuditLogWithAnalytics, AuthnAnalyticsSink,
        NoopAuthnAnalyticsSink, RichAuthnEvent, UserAgentSummary,
    };
    pub use axess_core::authn::{
        ArchiveBatchId, AuditArchiver, AuditRetentionLoop, AuditRetentionPolicy,
        AuditRetentionSource, NoopAuditArchiver, RetentionError, RetentionTickReport,
    };
    /// The filesystem-backed reference [`AuditArchiver`] and its error.
    #[cfg(feature = "audit-archive-fs")]
    #[cfg_attr(docsrs, doc(cfg(feature = "audit-archive-fs")))]
    pub use axess_core::authn::{FilesystemArchiveError, FilesystemAuditArchiver};
    pub use axess_core::{
        ActiveSessionsError, Actor, AuditContext, AuditOutcome, AuditQuery, AuditTrail, AuthEvent,
        AuthEventBuilder, AuthEventStatus, AuthEventType, AuthFailureReason, AuthMethod,
        AuthnBackend, AuthnError, AuthnScope, AuthnService, AuthnServiceBuilder, BreachCheckError,
        BreachCheckUnavailable, BreachedPasswordCheck, BreachedPasswordList, ChosenPasswordError,
        CounterUnavailable, DeviceId, EmailOtpConfig, EntityState, EventQueryFilter, FactorConfig,
        FactorCredential, FactorKind, FactorOutcome, FactorSecret, FactorStep, FactorStore,
        FactorTemplate, FederatedProvider, Fido2Config, Fido2CredentialClaim, HotpConfig,
        IdentityAdmin, IdentityAuthnLog, IdentityLookup, IdentityPasswordHistory,
        IdentityPasswordReset, IdentityStore, IpPolicy, LdapBindFactorConfig, LockoutPolicy,
        LockoutPolicyError, LoginOutcome, NoSessionRegistryError, NoopAuthnLog, OtpAlgorithm,
        PasswordConfig, PasswordRules, PrepareOutcome, ProvisioningError, RequestAudit,
        RequestAuthnService, ResolvedFactor, SealedFactorSecret, SessionUnverified,
        SessionValidator, SignupOutcome, SignupVerification, StatusCause, StatusDetail, Tenant,
        TenantBootstrap, TenantId, Throttle, ThrottleKey, ThrottleState, ThrottleSubject,
        TotpConfig, UnreadableReason, UnreadableRows, User, UserId, ZeroizedString, create_tenant,
        default_catalog,
    };
    // What `UserId::try_new` refuses with, and the guard a store's
    // `create_user` calls.
    pub use axess_core::authn::ids::{IdError, ensure_user_id_not_reserved};
    pub use axess_factors::{
        Argon2Cost, Argon2CostError, GeneratedRecoveryCodes, HOTP_LENGTH, HotpAlgorithm,
        HotpThrottle, NewPasswordError, PepperTooShort, RECOVERY_CODE_COUNT, RecoveryCodePepper,
        RecoveryCodesConfig, StoredRecoveryCode, TOTP_LENGTH, TOTP_PERIOD, TotpAlgorithm,
        TotpVerifyParams, build_totp_uri, check_password_breached, count_in_range,
        generate_password_hash, generate_password_hash_with_rng, generate_recovery_codes,
        generate_recovery_codes_peppered, generate_totp_secret, hash_new_password,
        hash_new_password_checked, normalize_recovery_code, range_prefix, verify_hotp,
        verify_password, verify_recovery_code, verify_totp,
    };
}

// Authorization re-exports from axess-core with module-level docs.
//
// `authz` is the canonical spelling used throughout the workspace (matches
// the `Authz*` type prefix convention). `authorization` is kept as a thin
// alias for prose-friendly imports and to match the OAuth/OIDC spec
// vocabulary; new code should prefer `axess::authz`.
#[cfg(feature = "authz")]
pub mod authz;

/// Long-form alias of [`crate::authz`]. Prefer `axess::authz` in new code.
#[cfg(feature = "authz")]
pub mod authorization {
    pub use crate::authz::*;
}

// Top-level authz re-exports for convenience. Prefer `axess::authz::*` in new code;
// keep these at the root for compatibility and low-friction migration.
#[cfg(feature = "authz")]
pub use authz::{
    AuthzDecision, AuthzDenied, AuthzEntityProvider, AuthzError, AuthzRefusal, AuthzSession,
    AuthzStore, AuthzUndecided, BuildRequestContext, NoContext, PolicyEvaluator, PolicyStore,
    ProviderError, StandardRequestContext, make_action_uid, make_entity_uid,
};

/// Request ID middleware. Re-exports [`axess_core::middleware::request_id`].
#[cfg(feature = "request-id")]
pub mod request_id {
    pub use axess_core::middleware::request_id::*;
}

/// Shared-secret authentication for internal machine callers. Re-exports
/// [`axess_core::middleware::service_secret`].
#[cfg(feature = "service-secret")]
pub mod service_secret {
    pub use axess_core::middleware::service_secret::*;
}

/// Bearer JWT workload authentication: the check `stack.bearer_tokens(..)`
/// applies, and the workload it proves. Re-exports
/// [`axess_factors::bearer`].
#[cfg(feature = "bearer")]
#[cfg_attr(docsrs, doc(cfg(feature = "bearer")))]
pub mod bearer {
    pub use axess_factors::bearer::*;
}

/// W3C Trace Context middleware. Re-exports [`axess_core::middleware::trace_context`].
#[cfg(feature = "trace-context")]
pub mod trace_context {
    pub use axess_core::middleware::trace_context::*;
}

/// CSRF protection middleware. Re-exports [`axess_core::middleware::csrf`].
pub mod csrf {
    pub use axess_core::middleware::csrf::*;
}

// In-memory backend for prototyping. Wraps mock identity/factor stores;
// gated behind `testing` so production builds cannot ship it.
#[cfg(feature = "testing")]
pub use axess_core::InMemoryBackend;

pub mod backends;

/// Device identity, fingerprint extraction, lifecycle, and per-tenant PII
/// tokenisation. Re-exports [`axess_core::device`].
#[cfg(feature = "device")]
pub mod device {
    /// Revokes the devices of a compromised token family and their tokens,
    /// for a refresh store with a compromise hook of its own.
    pub use axess_core::device::cascade_revoke_devices_and_tokens;
    /// Writes device and device-key audit rows through an identity store's
    /// `record_event`.
    pub use axess_core::device::events::IdentityStoreEventSink;
    /// The default bound on a user's `Unknown` devices, the most entries of
    /// a device cookie that are read, and the cookie value of a device's
    /// token.
    pub use axess_core::device::{
        DEFAULT_MAX_UNKNOWN_DEVICES_PER_USER, MAX_DEVICE_COOKIE_ENTRIES, cookie_value,
    };
    pub use axess_core::{
        AttestationClass, BindingsUpdate, BoundDevice, CachedDeviceStore, CascadingRefreshStore,
        DefaultFingerprintExtractor, Device, DeviceBinding, DeviceCookieConfig, DeviceEventSink,
        DeviceFingerprintExtractor, DeviceLifecycleService, DevicePiiCategory, DevicePiiMapping,
        DevicePiiResolver, DevicePiiStore, DeviceRequest, DeviceResolver, DeviceStore, DeviceToken,
        DeviceTrustLevel, FingerprintHash, LifecycleDeviceResolver, LifecycleResolveError,
        MemoryDevicePiiStore, MemoryDevicePiiStoreError, MemoryDeviceStore, MemoryDeviceStoreError,
        NoopDeviceEventSink, NoopDeviceResolver, OwnerClaim, PiiToken, PresentedDevice,
        ProvenDevice, REDACTED_PLACEHOLDER, RedactedResolver, ResolveContext, ResolvedDevice,
        ResolvedOrKept, RevokeDeviceError, StepUpPolicy, StepUpPolicyBuilder, SweepConfig,
        SweepConfigBuilder, SweepConfigError, SweepCounts, TenantLookup, TenantPepperResolver,
        TenantSource, TrustTransition, UserDevice, cascade_revoke_by_refresh_family_and_tokens,
        cascade_revoke_devices, decide_step_up_for_optional, decide_step_up_for_user,
        revoke_device,
    };
}

/// Device keys: the values a device-bound session is made of and, with the
/// `device-keys` feature, the service that registers and proves them.
/// Re-exports [`axess_core::device_key`].
pub mod device_key {
    pub use axess_core::device_key::*;

    /// The proof verifier the key service is built on: `KeyProofError` (what
    /// `DeviceKeyError::Proof` carries), the proof shapes, the browser
    /// draft's wire names (`key_proof::browser_draft`) and, with `testing`,
    /// the software key a test registers and signs with
    /// (`key_proof::testing::SoftwareKey`).
    #[cfg(feature = "device-keys")]
    pub use axess_factors::key_proof;
}

// Device-store backends are now grouped under `backends::{sqlite,postgres,valkey,memory}::DeviceStore`
// (and `DeviceStoreError`); see the `backends` module above.

// DST utilities. Clock + RNG abstractions for deterministic-simulation
// testing. Production `Clock`/`FixedClock`/`SecureRng`/`SystemClock`/`SystemRng`
// are unconditional; the mock counterparts are gated behind `testing`.
pub use axess_core::{Clock, FixedClock, SecureRng, SystemClock, SystemRng};

// The time types every `now`, stamp and expiry of the API is written in, so
// an adopter names them through the facade.
pub use axess_core::{SignedDuration, TimeError, Timestamp, Until, UtcDate};

/// In-process IdP. Re-exports the production [`LocalIdp`] and (under
/// `testing`) the
#[cfg_attr(feature = "testing", doc = " [`LocalIdpFixture`]")]
#[cfg_attr(not(feature = "testing"), doc = " `LocalIdpFixture`")]
/// test double. See
/// [`axess_core::local_idp`] for the full surface.
///
/// [`LocalIdp`]: axess_core::local_idp::LocalIdp
#[cfg_attr(
    feature = "testing",
    doc = " [`LocalIdpFixture`]: axess_core::testing::local_idp::LocalIdpFixture"
)]
#[cfg(feature = "local-idp")]
pub mod local_idp {
    pub use axess_core::local_idp::{
        IssuanceError, LifetimeFault, LoadedKeys, LocalIdp, LocalIdpKeyStore, LocalIdpMetadata,
        MemoryLocalIdpKeyStore, MemoryLocalIdpKeyStoreError,
    };
    /// What a signing key is made for.
    pub use axess_factors::jwt::Algorithm;
    /// RFC 8414 discovery document + axum handler functions.
    pub mod discovery {
        pub use axess_core::local_idp::discovery::{LocalIdpMetadata, handlers};
    }
    // Primitives shared between the production `LocalIdp` and the test
    // `LocalIdpFixture`. Live outside `crate::testing` so production
    // builds with `local-idp` do not transitively pull mocks.
    pub use axess_core::local_idp::primitives::{
        IssuanceEvent, IssuanceListener, LocalIdpKeyError, LocalIdpSigningKey, MintClaims,
    };
    // Test fixture variants of LocalIdp (keypair-per-`new`, mock listeners,
    // recording helpers). Gated behind `testing`.
    #[cfg(feature = "testing")]
    pub use axess_core::testing::local_idp::{
        LocalIdpFixture, MockIssuanceListener, RecordedIssuance,
    };
}

// Observability
pub use axess_core::{
    AuditMetrics, AuthFlowMetrics, AuthzCacheMetrics, AxessMetrics, CompositeHealthCheck,
    CompositeStatus, CsrfRefusal, DeviceKeyMetrics, FactorMetrics, HealthCheck, HealthStatus,
    MetricSinks, NoopMetrics, ProviderCategory, ProviderRegistryMetrics, RequestGuardMetrics,
    RotationMetrics, SessionMetrics,
};

// Rate limiting: the limiter, whose constructor names its key, and the
// per-account login limit.
pub use axess_core::{
    KeyRequest, LimitedLogin, LimitedLoginRejection, LoginHandlers, LoginIdentified,
    LoginKeyRequest, RateLimitConfig, RateLimitConfigBuilder, RateLimited, RateLimiter, Then,
    limit_key,
};

/// The host a request names, read one way for every reader: the CSRF
/// origin guards, the device-key origins and the login limit's tenant
/// function.
pub use axess_core::RequestHost;

/// The client's address, resolved once per request by the edge.
///
/// Ungated, and deliberately not under `authz`: the rate limiter, the audit
/// trail and the device gate all need an address, and none of them should
/// compile a policy engine to get one.
pub mod client_address {
    pub use axess_core::client_address::{
        CidrParseError, ClientAddress, Ipv6Grouping, Ipv6GroupingError, Source, TrustedProxies,
    };
}

/// The stack: the edge a router is served through, the levels, and gates
/// typed by the level they stand at. See [`axess_core::stack`].
pub mod stack {
    pub use axess_core::stack::{
        App, AuthGate, AuthStack, BeforeCsrf, CheckFuture, CsrfApplied, CsrfDue, Edge,
        EdgeAssembly, EdgeProfile, GateFn, GateState, Guarded, GuardedAssembly, HandlerGates,
        HasBearer, HasCertificates, HasPrincipals, HasRequestIds, HasServiceCaller,
        HasTraceContext, HasWorkloadSteps, InCsrf, InSession, IntoGate, IpPeer, KeysNeed, Level,
        MethodGates, NoKeys, OutsideSession, PathGate, Peer, RouterGates, RouterWide, Served,
        SessionOnly, SessionOnlyAssembly, SessionState, SessionWritable, Sessionless, StackError,
        StackState, Stacked, StepsFit, UnixPeer, gate_fn, gate_fn_with_state, gate_kind, level,
    };
    #[cfg(feature = "mtls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mtls")))]
    pub use axess_core::stack::{Certificates, CertifiedPeer, PeerCertificates};
    // The device-key routes a session assembly's `device_keys(..)` mounts,
    // and the marker of an assembly held to device keys.
    #[cfg(feature = "device-keys")]
    #[cfg_attr(docsrs, doc(cfg(feature = "device-keys")))]
    pub use axess_core::stack::{KeyRoutes, LimitedKeyRoutes, WithKeys};
}

pub use stack::{
    App, AuthGate, AuthStack, BeforeCsrf, Edge, EdgeAssembly, GateFn, GateState, Guarded,
    GuardedAssembly, HandlerGates, IpPeer, MethodGates, Peer, RouterGates, Served, SessionOnly,
    SessionOnlyAssembly, SessionState, Sessionless, StackError, Stacked, UnixPeer, gate_fn,
    gate_fn_with_state, gate_kind, level,
};

/// The gate traits, brought into scope without names:
/// `use axess::prelude::*;` lets a file call `.gate(..)` on routers,
/// method routers and handlers, and `.limit_logins(..)` on a login handler.
pub mod prelude {
    pub use axess_core::LoginHandlers as _;
    pub use axess_core::stack::{HandlerGates as _, MethodGates as _, RouterGates as _};
}

/// Notices between the instances of a deployment that something was
/// reloaded: the policies (`authz`) or a provider
/// (`AuthnServiceBuilder::with_provider_coordinator`).
pub use axess_core::reload;

/// Input validation helpers (`is_valid_password`, `meets_password_rules`,
/// `is_valid_email`, ...). Re-exports [`axess_core::validation`].
pub use axess_core::validation;

/// The security profile: `SecurityProfile::Standard` restates the library's
/// defaults as named values and `SecurityProfile::Strict` is the tightened
/// set for a deployment that holds money or regulated data; `ProfileValues`
/// is read, changed and applied to each configuration type, and a service
/// builder put under a profile is held to it when the service is built
/// (`ProfileSetting`, `AuthnBuildError`). Re-exports
/// [`axess_core::profile`]; the `sqlite` and `fapi` examples apply it.
pub mod profile {
    pub use axess_core::profile::{
        AuthnBuildError, ProfileError, ProfileSetting, ProfileValues, SecurityProfile,
    };
}

/// JWT verification primitives and, under `jwt-svid`, SPIFFE JWT-SVID
/// resolution.
///
/// At the root rather than under `federation`, and gated on `jwt` rather
/// than `oauth`, so `features = ["jwt-svid"]` reaches the resolver and a
/// workload deployment with no OAuth in sight does not enable OAuth.
///
/// [`encode`](crate::jwt::encode), [`decode`](crate::jwt::decode),
/// [`sign`](crate::jwt::sign) and [`verify`](crate::jwt::verify) are
/// `jsonwebtoken`'s operations after
/// [`ensure_crypto_provider`](crate::jwt::ensure_crypto_provider). With
/// both backends compiled in, `jsonwebtoken` panics on an operation that
/// comes before any provider is installed, so an application's own code
/// that signs or verifies with `jsonwebtoken` goes through them.
#[cfg(feature = "jwt")]
pub mod jwt {
    #[cfg(feature = "jwt-svid")]
    pub use axess_factors::jwt::svid;
    pub use axess_factors::jwt::{
        Algorithm, claims, decode, encode, ensure_crypto_provider, policy, sign, validation,
        verifier, verify,
    };
}

/// External identity providers and federation adapters. Mirrors
/// [`axess_core::federation`].
pub mod federation {
    /// FIDO2 / WebAuthn passkey provider.
    ///
    /// The `fido2` feature builds on webauthn-rs 0.6, which brings one
    /// pre-release crate into the build, kbkdf 0.1.0-rc.1;
    /// [`axess_factors::fido2`] says how to keep the lockfile on it.
    #[cfg(feature = "fido2")]
    pub mod fido2 {
        pub use axess_core::authn::service::DiscoverableLogin;
        pub use axess_factors::fido2::{
            AttestationCaList, AuthenticatorAttachment, CredentialID, DEFAULT_FIDO2_CEREMONY,
            DEFAULT_FIDO2_MAX_AUTHN_AGE, DefaultFido2Provider, DiscoverableCredential,
            DiscoverablePrompt, Fido2Authentication, Fido2Ceremony, Fido2Credential, Fido2Key,
            Fido2Options, Fido2Provider, Fido2Registration, SecurityKeyVerification,
        };
    }

    /// LDAP bind authentication.
    #[cfg(feature = "ldap")]
    pub mod ldap {
        pub use axess_core::{
            LdapBindResult, LdapError, LdapGroupSearch, LdapProvider, LdapProviderConfig,
        };
    }

    /// OAuth 2.0 / OIDC providers, including the FAPI 2.0 profile (`fapi`
    /// is an alias for `oauth`).
    #[cfg(feature = "oauth")]
    pub mod oauth;

    /// mTLS workload-identity resolution via SPIFFE X509-SVID.
    #[cfg(feature = "mtls")]
    pub mod mtls {
        /// The DER form of a certificate, the element of a chain.
        pub use axess_core::stack::CertificateDer;
        pub use axess_core::stack::{Certificates, CertifiedPeer, PeerCertificates};
        pub use axess_factors::mtls::{MtlsError, MtlsResolver, SpiffeIdComponents, peek_spiffe};
    }

    /// RFC 7636 PKCE `code_verifier` predicate for application-side
    /// validation.
    pub mod pkce {
        pub use axess_factors::pkce::*;
    }

    /// Workload identity from any bearer-JWT issuer, through a claim
    /// mapping you supply; `examples/workload-identity` has mappings for
    /// common issuers.
    #[cfg(feature = "jwt")]
    pub use axess_factors::federation::workload;
}

/// User login over plain OAuth 2.0 ("social login"), behind the `social`
/// feature.
///
/// # Security
///
/// Weaker than OIDC under [`federation::oauth`]: claims come from a
/// userinfo endpoint trusted by TLS alone, not from a signed token. Use it
/// only for an IdP without OIDC, such as GitHub user login.
#[cfg(feature = "social")]
pub mod social {
    /// The cause inside `SocialError::ClientBuild`.
    pub use axess_factors::egress::ClientBuildError;
    pub use axess_factors::social::{
        AuthUrl, SocialClaims, SocialError, SocialProvider, SocialProviderConfig,
    };
}

/// Workload identity; re-exports [`axess_core::workload`]. The
/// `workload-id` feature enables JWT-SVID, mTLS, bearer JWT and outbound
/// credentials; the cloud exchanges have their own features (`aws-sts`,
/// `gcp-wif`, `azure-fic`). `WorkloadResolver` needs `jwt`.
#[cfg(any(
    feature = "jwt",
    feature = "jwt-svid",
    feature = "mtls",
    feature = "outbound-oauth",
    feature = "outbound-mtls",
    feature = "aws-sts",
    feature = "gcp-wif",
    feature = "azure-fic",
    feature = "spire",
))]
pub mod workload {
    /// The cause inside the STS errors' `ClientBuild` variant.
    #[cfg(any(feature = "aws-sts", feature = "azure-fic", feature = "gcp-wif"))]
    pub use axess_core::ClientBuildError;
    /// The names a workload resolver is built from and answers with, and the
    /// extractor a handler takes the result by.
    pub use axess_core::principal::{
        AuthWorkloadPrincipal, IdentityError, Issuer, PrincipalResolver, TrustDomain, WorkloadId,
        WorkloadPrincipal,
    };
    pub use axess_core::workload::*;
}

/// The rustls cryptography provider. The mTLS and SPIRE configurations
/// take the provider as an argument and read none the process installed;
/// the HTTP and LDAP clients run on the one the process installed and are
/// refused while there is none, so an application calls
/// [`install_default_provider`](tls::install_default_provider) at start.
/// [`default_provider`](tls::default_provider) is aws-lc-rs, offering the
/// post-quantum hybrid key exchange groups first;
/// [`cnsa_transition_provider`](tls::cnsa_transition_provider) is the
/// strict one, ML-KEM-1024, SecP384r1MLKEM1024 and P-384 with AES-256-GCM
/// over TLS 1.3 and ECDSA P-384 or ML-DSA-87 signatures, which
/// [`install_cnsa_transition_provider`](tls::install_cnsa_transition_provider)
/// installs for the HTTP and LDAP clients.
/// Re-exports [`axess_core::tls`].
#[cfg(any(
    feature = "outbound-mtls",
    feature = "oauth",
    feature = "social",
    feature = "outbound-oauth",
    feature = "ldap",
    feature = "aws-sts",
    feature = "azure-fic",
    feature = "gcp-wif",
    feature = "delegated-exchange",
    feature = "delegated-stored",
    feature = "delegated-stored-encrypted"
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
        feature = "gcp-wif",
        feature = "delegated-exchange",
        feature = "delegated-stored",
        feature = "delegated-stored-encrypted"
    )))
)]
pub mod tls {
    pub use axess_core::tls::{
        OtherProviderInstalled, cnsa_transition_provider, default_provider,
        install_cnsa_transition_provider, install_default_provider,
    };
    /// Whom the HTTP clients believe: the operating system's trust store
    /// (the default), the bundled web roots (`bundled-roots`), or the
    /// deployment's own set, chosen on the egress policy or for one client.
    #[cfg(any(
        feature = "oauth",
        feature = "social",
        feature = "outbound-oauth",
        feature = "aws-sts",
        feature = "azure-fic",
        feature = "gcp-wif",
        feature = "delegated-exchange",
        feature = "delegated-stored",
        feature = "delegated-stored-encrypted"
    ))]
    pub use axess_factors::egress::{TrustAnchors, TrustAnchorsError};
}

/// On-behalf-of (OBO) access. Re-exports [`axess_core::delegated`].
/// Submodules: `stored` (persistent user-authorized delegation, gated on
/// `delegated-stored`) and `exchange` (RFC 8693 Token Exchange, gated on
/// `delegated-exchange`).
#[cfg(any(feature = "delegated-stored", feature = "delegated-exchange"))]
pub mod delegated {
    /// The cause inside `DelegatedError::ClientBuild`.
    pub use axess_core::ClientBuildError;
    pub use axess_core::delegated::*;
}

// Factor verification functions from axess-factors
pub use axess_factors::{
    BreachCheckError, BreachCheckUnavailable, BreachedPasswordCheck, GeneratedRecoveryCodes,
    HOTP_LENGTH, HotpAlgorithm, NewPasswordError, PepperTooShort, RECOVERY_CODE_COUNT,
    RecoveryCodePepper, RecoveryCodesConfig, StoredRecoveryCode, TOTP_LENGTH, TOTP_PERIOD,
    TotpAlgorithm, TotpVerifyParams, build_totp_uri, check_password_breached, count_in_range,
    generate_password_hash, generate_password_hash_with_rng, generate_recovery_codes,
    generate_recovery_codes_peppered, generate_totp_secret, hash_new_password,
    hash_new_password_checked, normalize_recovery_code, range_prefix, verify_hotp, verify_password,
    verify_recovery_code, verify_totp,
};

// The authorization macros, re-exported from axess-core where they live.
#[cfg(feature = "authz")]
pub use axess_core::{require_authz, route_gate};

/// Doctests: the quick start of the README compiles with the features it
/// lists.
#[cfg(all(doctest, feature = "sqlite", feature = "authz", feature = "testing"))]
#[doc = include_str!("../README.md")]
struct ReadmeQuickStart;

// WebSocket helpers (revocation-aware connection wrapper) re-exported
// from axess-core where the implementation lives.
#[cfg(feature = "ws")]
pub use axess_core::middleware::ws;
