//! Authentication layer: identity lookup, factor verification, session management.
//!
//! # Module layout
//!
//! - `types`: [`User`], [`Tenant`], [`EntityState`], [`LockoutPolicy`], [`AuthnScope`]
//! - `factor`: [`FactorKind`], [`FactorConfig`], [`FactorCredential`], [`ZeroizedString`]
//! - `event`: [`AuthEvent`], [`AuthEventBuilder`], [`AuthEventType`], [`AuthEventStatus`],
//!   [`AuthFailureReason`]
//! - `store`: [`IdentityStore`], [`FactorStore`], [`AuthnBackend`], [`AuthMethod`]
//! - `service`: [`AuthnService`], [`RequestAuthnService`], [`AuthnServiceBuilder`], [`LoginOutcome`], [`SignupOutcome`], [`FactorOutcome`]
//! - `error`: [`AuthnError`]
//!
//! # Name prefixes
//!
//! - `Authn`: authentication only (`AuthnService`, `AuthnError`,
//!   `AuthnScope`, `AuthnBackend`).
//! - `Auth`: shared by authentication and authorization (`AuthSession`,
//!   `AuthState`, `AuthEvent`, `AuthMethod`).
//! - `Authz`: authorization only (`AuthzStore`, `AuthzSession`,
//!   `AuthzError`, `AuthzDenied`).

pub mod assurance;
pub mod audit;
pub mod error;
pub mod event;
pub mod factor;
pub mod factor_secret;
pub mod ids;
pub mod provisioning;
pub mod service;
pub mod store;
pub mod types;

pub use audit::analytics::{
    AnalyticsClosed, AnalyticsWorker, AuditLogWithAnalytics, AuthnAnalyticsSink,
    NoopAuthnAnalyticsSink, RichAuthnEvent, UserAgentSummary,
};
pub use audit::archive::{
    ArchiveBatchId, AuditArchiver, AuditRetentionLoop, AuditRetentionPolicy, AuditRetentionSource,
    NoopAuditArchiver, RetentionError, RetentionTickReport,
};
#[cfg(feature = "audit-archive-fs")]
pub use audit::archive::{FilesystemArchiveError, FilesystemAuditArchiver};
pub use error::AuthnError;
pub use event::{
    AuditContext, AuthEvent, AuthEventBuilder, AuthEventStatus, AuthEventType, AuthFailureReason,
    RequestAudit,
};
pub use factor::{
    BreachCheckError, BreachCheckUnavailable, BreachedPasswordCheck, EmailOtpConfig, FactorConfig,
    FactorCredential, FactorKind, FactorSecret, FactorStep, FactorTemplate, FederatedProvider,
    Fido2Config, HotpConfig, LdapBindFactorConfig, NewPasswordError, OtpAlgorithm, PasswordConfig,
    PasswordRules, SealedFactorSecret, TotpConfig, ZeroizedString, default_catalog,
};
pub use ids::{DeviceId, IdError, TenantId, UserId};
pub use provisioning::{ProvisioningError, TenantBootstrap, create_tenant};
pub use service::OtherSessionsError;
pub use service::{
    ActiveSessionsError, Actor, AuthnService, AuthnServiceBuilder, ChosenPasswordError,
    FactorOutcome, LoginOutcome, NoSessionRegistryError, PrepareOutcome, RequestAuthnService,
    SessionUnverified, SessionValidator, SignupOutcome, SignupVerification,
};
#[cfg(feature = "oauth")]
pub use service::{DEFAULT_JWKS_REFRESH_INTERVAL, DEFAULT_SID_MAP_CAPACITY};
pub use store::{
    AuditOutcome, AuditQuery, AuditTrail, AuthMethod, AuthnBackend, EventQueryFilter, FactorStore,
    Fido2CredentialClaim, IdentityAdmin, IdentityAuthnLog, IdentityLookup, IdentityPasswordHistory,
    IdentityPasswordReset, IdentityStore, NoopAuthnLog, ResolvedFactor, UnreadableReason,
    UnreadableRows,
};
pub use types::{
    AuthnScope, CounterUnavailable, EntityState, IpPolicy, LockoutPolicy, LockoutPolicyError,
    ScopeColumns, StatusCause, StatusDetail, Tenant, Throttle, ThrottleKey, ThrottleState,
    ThrottleSubject, User,
};
