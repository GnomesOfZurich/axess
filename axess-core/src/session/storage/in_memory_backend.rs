//! Ready-to-use in-memory authentication backend for prototyping and examples.
//!
//! `InMemoryBackend` provides a zero-configuration identity and factor store
//! that runs entirely in memory. Use it to get a working login flow in minutes
//! before committing to a database schema.
//!
//! # Example
//!
//! ```rust
//! use axess_core::session::storage::in_memory_backend::InMemoryBackend;
//!
//! let backend = InMemoryBackend::new()
//!     .with_default_tenant("default", "Default Tenant")
//!     .with_user_password("alice", "default", "Sample2+")
//!     .with_user_password("bob", "default", "s3cret!");
//! ```
//!
//! # Limitations
//!
//! - Data is lost on process restart; there is no persistence.
//! - Passwords are hashed with Argon2id at registration time (realistic latency).
//! - Not suitable for production; use `SqliteSessionStore`, `PostgresSessionStore`,
//!   or `ValkeySessionStore` for persistent deployments.

use crate::authn::store::AuditOutcome;
use crate::authn::{
    factor::{FactorConfig, FactorKind, PasswordConfig, PasswordRules, ZeroizedString},
    ids::{TenantId, UserId},
    store::{AuthMethod, FactorStore},
    types::{AuthnScope, EntityState, Tenant, User},
};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore, MockStoreError};
use std::sync::Arc;

/// In-memory authentication backend for prototyping and examples.
///
/// Wraps the thread-safe `MockIdentityStore` and `MockFactorStore` with a
/// higher-level API. Suitable for examples, demos, and integration tests.
///
/// See the [module documentation](self) for usage.
#[derive(Clone)]
pub struct InMemoryBackend {
    pub(crate) identity: MockIdentityStore,
    pub(crate) factors: MockFactorStore,
    clock: Arc<dyn axess_clock::Clock>,
    sessions: Option<crate::session::MemorySessionRegistry>,
}

impl Default for InMemoryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryBackend {
    /// Create an empty backend with no users or tenants.
    pub fn new() -> Self {
        let factors = MockFactorStore::new();
        Self {
            // Linked, so erasing a user also erases its factor configs and
            // auth methods.
            identity: MockIdentityStore::new().with_factor_store(&factors),
            factors,
            clock: Arc::new(axess_clock::SystemClock),
            sessions: None,
        }
    }

    /// Name the [`MemorySessionRegistry`](crate::session::MemorySessionRegistry)
    /// this backend's users sign in through, so
    /// [`delete_user`](crate::authn::store::IdentityAdmin::delete_user) also
    /// ends every session registered for the erased user. The backend holds no
    /// sessions itself; without the link only identity and factor data are
    /// erased.
    pub fn with_session_registry(
        mut self,
        registry: crate::session::MemorySessionRegistry,
    ) -> Self {
        self.sessions = Some(registry);
        self
    }

    /// Stamp the tenants and users registered afterwards with `clock`
    /// (default: the system clock), and read the identity store's time from
    /// it, so a failed attempt and the lockout derived from it follow it too.
    ///
    /// Call this first in the builder chain: a record registered before it
    /// keeps the time it was created with.
    pub fn with_clock(mut self, clock: impl axess_clock::Clock) -> Self {
        let clock: Arc<dyn axess_clock::Clock> = Arc::new(clock);
        self.identity = self.identity.with_clock(Arc::clone(&clock));
        self.clock = clock;
        self
    }

    /// Serve `policy` as every tenant's lockout policy (default:
    /// [`LockoutPolicy::default`](crate::authn::LockoutPolicy::default)).
    ///
    /// A service built under a security profile holds the policy a store
    /// gives it to the profile's lockout values, and reports a looser one at
    /// `error` once: give the backend the profile's policy, as
    /// [`ProfileValues::lockout_policy`](crate::profile::ProfileValues::lockout_policy)
    /// makes it, and the service serves it as it stands.
    pub fn with_lockout_policy(mut self, policy: crate::authn::LockoutPolicy) -> Self {
        self.identity = self.identity.with_lockout_policy(policy);
        self
    }

    /// Register a default tenant with the given ID and display name.
    ///
    /// This tenant is returned by `default_tenant()` and used when the
    /// application is single-tenant.
    pub fn with_default_tenant(
        mut self,
        id: impl Into<Arc<str>>,
        name: impl Into<Arc<str>>,
    ) -> Self {
        let id_arc: Arc<str> = id.into();
        let name = name.into();
        let now = self.clock.now();
        let tenant = Tenant {
            // Typed `TenantId` is a Uuid newtype; derive deterministically
            // from the human identifier so repeated calls produce the
            // same id (tests rely on this) without requiring the caller
            // to mint a UUID by hand.
            id: axess_identity::testing::tenant(&id_arc),
            identifier: id_arc,
            display_name: name,
            status: EntityState::Active,
            created_by: UserId::system(),
            created_at: now,
            updated_by: UserId::system(),
            updated_at: now,
        };
        self.identity = self.identity.with_default_tenant(tenant);
        self
    }

    /// Register a user with password authentication.
    ///
    /// Creates the user, hashes the password with Argon2id, and configures a
    /// `password` authentication method. The user is immediately `Active`.
    ///
    /// `tenant_id` must match a previously registered tenant (see
    /// [`with_default_tenant`](Self::with_default_tenant)).
    ///
    /// The user's id is derived from `username`
    /// (`axess_identity::testing::user(username)`), so registering the same
    /// username in the same tenant again replaces the user. A username whose
    /// id is held by another user, of another tenant or of this one under a
    /// different username, gets an id derived from `"{username}@{tenant_id}"`
    /// instead, so the two stay separate users.
    pub fn with_user_password(
        mut self,
        username: impl Into<Arc<str>>,
        tenant_id: impl Into<Arc<str>>,
        password: &str,
    ) -> Self {
        let username = username.into();
        let tenant_id_arc: Arc<str> = tenant_id.into();
        // Typed ids are Uuid newtypes derived deterministically from the
        // human identifiers so successive `with_user_password(...)` calls
        // for the same identifier resolve to the same row.
        let tenant_id = axess_identity::testing::tenant(&tenant_id_arc);
        // The plain username's id, unless another tenant holds it; then an id
        // from the username and tenant together, unless another tenant holds
        // that too (a literal username such as `a@b` can); then the same
        // pair length-prefixed, which no username can imitate.
        // An id is free when no user holds it, or when the user holding it is
        // this very username in this very tenant (registering it again
        // replaces it). A different username of the same tenant that
        // derived the same id is another user and keeps its id.
        let free = |id: &UserId| {
            self.identity
                .holder_of(id)
                .is_none_or(|(held_tenant, held_name)| {
                    held_tenant == tenant_id && held_name == username
                })
        };
        let user_id = [
            username.to_string(),
            format!("{username}@{tenant_id_arc}"),
            format!("{}:{tenant_id_arc}/{username}", tenant_id_arc.len()),
        ]
        .iter()
        .map(|name| axess_identity::testing::user(name))
        .find(free)
        .expect("a username taken in every tenant under all three id forms");

        let now = self.clock.now();
        let user = User {
            id: user_id,
            tenant_id,
            identifier: username.clone(),
            display_name: username.clone(),
            status: EntityState::Active,
            webauthn_id: None,
            created_by: UserId::system(),
            created_at: now,
            updated_by: UserId::system(),
            updated_at: now,
        };

        self.identity = self.identity.with_user(user);

        // Hash the password.
        let hash = axess_factors::generate_password_hash(password);
        let config = FactorConfig::Password(PasswordConfig {
            hash: ZeroizedString::new(hash),
            rules: PasswordRules::default(),
            password_id: None,
        });
        let scope = AuthnScope::User { user_id, tenant_id };
        self.factors = self.factors.with_factor(scope, config);

        // Register the password method.
        let method =
            AuthMethod::sequential("password", vec![FactorKind::Password], AuthnScope::System);
        self.factors = self.factors.with_method(&user_id, method);

        self
    }

    /// Return a reference to the underlying identity store (for advanced configuration).
    pub fn identity_store(&self) -> &MockIdentityStore {
        &self.identity
    }

    /// Return a reference to the underlying factor store (for advanced configuration).
    pub fn factor_store(&self) -> &MockFactorStore {
        &self.factors
    }
}

// ── Delegate identity tiers to inner MockIdentityStore ────────────────────────

impl crate::authn::store::IdentityLookup for InMemoryBackend {
    type Error = MockStoreError;

    async fn find_user(
        &self,
        identifier: &str,
        tenant_id: &TenantId,
    ) -> Result<Option<User>, Self::Error> {
        self.identity.find_user(identifier, tenant_id).await
    }

    async fn get_user(&self, user_id: &UserId) -> Result<Option<User>, Self::Error> {
        self.identity.get_user(user_id).await
    }

    async fn get_tenant(&self, tenant_id: &TenantId) -> Result<Option<Tenant>, Self::Error> {
        self.identity.get_tenant(tenant_id).await
    }

    async fn get_user_tenant(&self, user_id: &UserId) -> Result<Option<TenantId>, Self::Error> {
        self.identity.get_user_tenant(user_id).await
    }

    async fn find_tenant(&self, identifier: &str) -> Result<Option<Tenant>, Self::Error> {
        self.identity.find_tenant(identifier).await
    }

    async fn default_tenant(&self) -> Result<Tenant, Self::Error> {
        self.identity.default_tenant().await
    }

    async fn account_status(&self, user_id: &UserId) -> Result<EntityState, Self::Error> {
        self.identity.account_status(user_id).await
    }

    fn lockout_policy_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> crate::authn::types::LockoutPolicy {
        self.identity.lockout_policy_for_tenant(tenant_id)
    }

    async fn password_rules_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> Result<crate::authn::factor::PasswordRules, Self::Error> {
        self.identity.password_rules_for_tenant(tenant_id).await
    }

    async fn ip_policy_for_tenant(
        &self,
        tenant_id: &TenantId,
    ) -> Result<crate::authn::types::IpPolicy, Self::Error> {
        self.identity.ip_policy_for_tenant(tenant_id).await
    }
}

impl crate::authn::store::IdentityAuthnLog for InMemoryBackend {
    async fn record_event(
        &self,
        event: crate::authn::event::AuthEvent,
    ) -> Result<AuditOutcome, Self::Error> {
        self.identity.record_event(event).await
    }

    async fn record_failed_attempt(
        &self,
        user_id: &UserId,
        policy: &crate::authn::types::LockoutPolicy,
    ) -> Result<u32, Self::Error> {
        self.identity.record_failed_attempt(user_id, policy).await
    }

    async fn reserve_attempt(
        &self,
        user_id: &UserId,
        policy: &crate::authn::types::LockoutPolicy,
    ) -> Result<Option<u32>, Self::Error> {
        self.identity.reserve_attempt(user_id, policy).await
    }

    async fn release_attempt(&self, user_id: &UserId) -> Result<(), Self::Error> {
        self.identity.release_attempt(user_id).await
    }

    async fn failed_attempts(
        &self,
        user_id: &UserId,
        policy: &crate::authn::types::LockoutPolicy,
    ) -> Result<(u32, Option<axess_clock::Timestamp>), Self::Error> {
        self.identity.failed_attempts(user_id, policy).await
    }

    async fn reset_failed_attempts(&self, user_id: &UserId) -> Result<(), Self::Error> {
        self.identity.reset_failed_attempts(user_id).await
    }

    async fn throttle_state(
        &self,
        key: &crate::authn::types::ThrottleSubject,
    ) -> Result<Option<crate::authn::types::ThrottleState>, Self::Error> {
        self.identity.throttle_state(key).await
    }

    async fn record_throttle_failure(
        &self,
        key: &crate::authn::types::ThrottleSubject,
        throttle: &crate::authn::types::Throttle,
    ) -> Result<(), Self::Error> {
        self.identity.record_throttle_failure(key, throttle).await
    }

    async fn clear_throttle(
        &self,
        key: &crate::authn::types::ThrottleSubject,
    ) -> Result<(), Self::Error> {
        self.identity.clear_throttle(key).await
    }

    async fn record_last_login(
        &self,
        user_id: &UserId,
        at: axess_clock::Timestamp,
    ) -> Result<(), Self::Error> {
        self.identity.record_last_login(user_id, at).await
    }
}

impl crate::authn::store::IdentityAdmin for InMemoryBackend {
    async fn create_tenant(&self, tenant: Tenant) -> Result<(), Self::Error> {
        self.identity.create_tenant(tenant).await
    }

    async fn create_user(&self, user: User) -> Result<(), Self::Error> {
        self.identity.create_user(user).await
    }

    async fn activate_user(&self, user_id: &UserId) -> Result<(), Self::Error> {
        self.identity.activate_user(user_id).await
    }

    async fn suspend_user(
        &self,
        user_id: &UserId,
        detail: crate::authn::types::StatusDetail,
    ) -> Result<(), Self::Error> {
        self.identity.suspend_user(user_id, detail).await
    }

    /// Erase the user from the identity store (row, identifier index, failed
    /// attempts, password history, pending reset token), from the factor
    /// store (every factor config, passkey credential-id claim and auth
    /// method), and, when a registry is
    /// linked with [`with_session_registry`](Self::with_session_registry),
    /// invalidate its sessions. A missing user is `NotFound`.
    async fn delete_user(&self, user_id: &UserId) -> Result<(), Self::Error> {
        self.identity.delete_user(user_id).await?;
        if let Some(registry) = &self.sessions {
            use crate::session::store::SessionRegistry as _;
            match registry.invalidate_user(user_id).await {
                Ok(()) => {}
                Err(never) => match never {},
            }
        }
        Ok(())
    }

    async fn delete_candidates_created_before(
        &self,
        before: axess_clock::Timestamp,
        limit: usize,
    ) -> Result<Vec<User>, Self::Error> {
        let deleted = self
            .identity
            .delete_candidates_created_before(before, limit)
            .await?;
        if let Some(registry) = &self.sessions {
            use crate::session::store::SessionRegistry as _;
            for user in &deleted {
                match registry.invalidate_user(&user.id).await {
                    Ok(()) => {}
                    Err(never) => match never {},
                }
            }
        }
        Ok(deleted)
    }

    async fn assign_webauthn_id(
        &self,
        user_id: &UserId,
        minted: uuid::Uuid,
    ) -> Result<Option<uuid::Uuid>, Self::Error> {
        self.identity.assign_webauthn_id(user_id, minted).await
    }
}

impl crate::authn::store::IdentityPasswordHistory for InMemoryBackend {
    async fn record_password_hash(&self, user_id: &UserId, hash: &str) -> Result<(), Self::Error> {
        self.identity.record_password_hash(user_id, hash).await
    }

    async fn password_history(
        &self,
        user_id: &UserId,
        count: usize,
    ) -> Result<Vec<String>, Self::Error> {
        self.identity.password_history(user_id, count).await
    }
}

// ── Delegate FactorStore to inner MockFactorStore ──────────────────────────────

impl FactorStore for InMemoryBackend {
    type Error = MockStoreError;

    async fn resolve_factor(
        &self,
        scope: &AuthnScope,
        kind: FactorKind,
    ) -> Result<Option<crate::authn::store::ResolvedFactor>, Self::Error> {
        self.factors.resolve_factor(scope, kind).await
    }

    async fn load_factor(
        &self,
        scope: &AuthnScope,
        kind: FactorKind,
    ) -> Result<Option<FactorConfig>, Self::Error> {
        self.factors.load_factor(scope, kind).await
    }

    async fn save_factor(
        &self,
        scope: &AuthnScope,
        config: FactorConfig,
    ) -> Result<(), Self::Error> {
        self.factors.save_factor(scope, config).await
    }

    async fn compare_and_save_factor(
        &self,
        scope: &AuthnScope,
        prior: &FactorConfig,
        updated: FactorConfig,
    ) -> Result<bool, Self::Error> {
        self.factors
            .compare_and_save_factor(scope, prior, updated)
            .await
    }

    async fn insert_factor_if_absent(
        &self,
        scope: &AuthnScope,
        config: FactorConfig,
    ) -> Result<bool, Self::Error> {
        self.factors.insert_factor_if_absent(scope, config).await
    }

    async fn available_methods(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
    ) -> Result<Vec<AuthMethod>, Self::Error> {
        self.factors.available_methods(user_id, tenant_id).await
    }

    async fn save_method(&self, scope: &AuthnScope, method: AuthMethod) -> Result<(), Self::Error> {
        self.factors.save_method(scope, method).await
    }

    async fn remove_method(&self, scope: &AuthnScope, name: &str) -> Result<(), Self::Error> {
        self.factors.remove_method(scope, name).await
    }

    async fn set_method_enabled(
        &self,
        scope: &AuthnScope,
        name: &str,
        enabled: bool,
    ) -> Result<bool, Self::Error> {
        self.factors.set_method_enabled(scope, name, enabled).await
    }

    /// Decided under the factor store's one lock, so of two registrations
    /// racing for one id exactly one claims it and the other is told who
    /// did.
    async fn claim_fido2_credential(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<crate::authn::store::Fido2CredentialClaim, Self::Error> {
        self.factors
            .claim_fido2_credential(tenant_id, user_id, credential_id)
            .await
    }

    async fn release_fido2_credential(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), Self::Error> {
        self.factors
            .release_fido2_credential(tenant_id, user_id, credential_id)
            .await
    }
}

#[cfg(test)]
mod in_memory_backend_tests;

impl crate::authn::store::IdentityPasswordReset for InMemoryBackend {
    async fn store_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        expires_at: axess_clock::Timestamp,
        now: axess_clock::Timestamp,
        max_live: usize,
    ) -> Result<bool, Self::Error> {
        self.identity
            .store_reset_token(user_id, token_hash, expires_at, now, max_live)
            .await
    }

    async fn verify_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: axess_clock::Timestamp,
    ) -> Result<bool, Self::Error> {
        self.identity
            .verify_reset_token(user_id, token_hash, now)
            .await
    }

    async fn check_reset_token(
        &self,
        user_id: &UserId,
        token_hash: &str,
        now: axess_clock::Timestamp,
    ) -> Result<bool, Self::Error> {
        self.identity
            .check_reset_token(user_id, token_hash, now)
            .await
    }
}
