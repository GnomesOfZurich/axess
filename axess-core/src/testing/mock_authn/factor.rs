//! The in-memory factor store and the pre-wired login fixture.

use super::{CallLog, MockIdentityStore, MockStoreError, note};
use crate::authn::store::Fido2CredentialClaim;
use crate::authn::{
    factor::{FactorConfig, FactorKind},
    ids::{TenantId, UserId},
    store::{AuthMethod, FactorStore},
    types::AuthnScope,
};
use crate::locked::lock;
use std::collections::{HashMap, hash_map::Entry};
use std::sync::{Arc, Mutex};

/// An auth method and whether it is enabled.
type ScopedMethod = (AuthMethod, bool);
/// `(tenant, credential id) -> user`: the passkey credential claims a store holds.
type Fido2Claims = Arc<Mutex<HashMap<(String, Vec<u8>), String>>>;

/// A write another request makes to a stored factor row.
type ConcurrentWrite = Arc<dyn Fn(&FactorConfig) -> FactorConfig + Send + Sync>;

/// In-memory [`FactorStore`] for unit tests.
///
/// Pre-load factor configs and auth methods using builder methods.
#[derive(Clone, Default)]
pub struct MockFactorStore {
    /// Shared call record; see [`CallLog`].
    call_log: Option<CallLog>,
    /// `scope_key::factor_kind_str` -> FactorConfig
    configs: Arc<Mutex<HashMap<String, FactorConfig>>>,
    /// `(tenant, credential id) -> user` claims taken by
    /// `claim_fido2_credential`, decided under one lock so two racing
    /// registrations cannot both win.
    fido2_claims: Fido2Claims,
    /// `user_id -> Vec<AuthMethod>` (legacy test fixture keyed by user)
    methods: Arc<Mutex<HashMap<String, Vec<AuthMethod>>>>,
    /// `scope.key()` -> Vec<(method, enabled)>: storage for
    /// `save_method` / `remove_method` / `set_method_enabled`.
    scoped_methods: Arc<Mutex<HashMap<String, Vec<ScopedMethod>>>>,
    /// Number of upcoming `compare_and_save_factor` calls that must
    /// report a CAS loss regardless of stored state. Lets tests
    /// exercise the retry/reload path inside
    /// `persist_fail_with_update`.
    cas_failures_remaining: Arc<std::sync::atomic::AtomicUsize>,
    /// Number of `compare_and_save_factor` calls that go through normally
    /// before the armed losses begin; see
    /// [`arm_cas_failures_after`](Self::arm_cas_failures_after).
    cas_skip_remaining: Arc<std::sync::atomic::AtomicUsize>,
    /// What a concurrent writer does to the stored row at the moment an armed
    /// swap loss fires; see
    /// [`arm_concurrent_write_on_lost_swap`](Self::arm_concurrent_write_on_lost_swap).
    concurrent_write: Arc<Mutex<Option<ConcurrentWrite>>>,
    /// Number of `resolve_factor` calls that go through normally before the
    /// armed outages begin; see
    /// [`arm_resolve_failures_after`](Self::arm_resolve_failures_after).
    resolve_skip_remaining: Arc<std::sync::atomic::AtomicUsize>,
    /// Number of upcoming `resolve_factor` calls that fail with
    /// [`MockStoreError::Unavailable`].
    resolve_failures_remaining: Arc<std::sync::atomic::AtomicUsize>,
    /// How long each `save_factor` takes before it stores; see
    /// [`arm_save_factor_delay`](Self::arm_save_factor_delay).
    save_factor_delay: Arc<Mutex<Option<std::time::Duration>>>,
    /// Whether `save_factor` fails; see
    /// [`arm_save_factor_failure`](Self::arm_save_factor_failure).
    fail_save_factor: Arc<std::sync::atomic::AtomicBool>,
    /// Number of upcoming `load_factor` calls that report no row even
    /// when one exists: a read that happened before a concurrent first
    /// write landed. Unit-test only.
    #[cfg(test)]
    blind_loads_remaining: Arc<std::sync::atomic::AtomicUsize>,
}

impl MockFactorStore {
    /// Create an empty mock factor store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Record this store's method lookups into `log`.
    pub fn with_call_log(mut self, log: &CallLog) -> Self {
        self.call_log = Some(log.clone());
        self
    }

    fn config_key(scope: &AuthnScope, kind: &FactorKind) -> String {
        format!("{}::{}", scope.key(), kind.as_str())
    }

    /// The next `n` `load_factor` calls report no row, as a read that
    /// raced ahead of a concurrent first write would.
    #[cfg(test)]
    pub(crate) fn arm_blind_loads(&self, n: usize) {
        self.blind_loads_remaining
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Register a factor configuration for a given scope.
    pub fn with_factor(self, scope: AuthnScope, config: FactorConfig) -> Self {
        let key = Self::config_key(&scope, &config.kind());
        lock(&self.configs).insert(key, config);
        self
    }

    /// Register the available authentication methods for a user.
    pub fn with_method(self, user_id: &UserId, method: AuthMethod) -> Self {
        lock(&self.methods)
            .entry(user_id.to_string())
            .or_default()
            .push(method);
        self
    }

    /// Drop every factor config and auth method held for one user: the
    /// `AuthnScope::User` rows and the per-user fixture methods.
    pub(crate) fn forget_user(&self, tenant_id: &TenantId, user_id: &UserId) {
        let scope_key = AuthnScope::User {
            tenant_id: *tenant_id,
            user_id: *user_id,
        }
        .key();
        let prefix = format!("{scope_key}::");
        lock(&self.configs).retain(|k, _| !k.starts_with(&prefix));
        lock(&self.scoped_methods).remove(&scope_key);
        lock(&self.methods).remove(user_id.to_string().as_str());
        // The user's passkey credential-id claims go with the user, so an
        // id the erased account held can be registered by another account.
        {
            let (tenant, user) = (tenant_id.to_string(), user_id.to_string());
            lock(&self.fido2_claims).retain(|(t, _), u| *t != tenant || *u != user);
        }
    }

    /// Arm the CAS-contention failure mode: the next `n` calls to
    /// [`crate::authn::store::FactorStore::compare_and_save_factor`]
    /// return `Ok(false)` regardless of whether the stored value matches
    /// `prior`. Lets tests drive the retry/reload path inside
    /// `persist_fail_with_update` without a real concurrent writer.
    pub fn arm_cas_failures(&self, n: usize) {
        self.cas_failures_remaining
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Like [`arm_cas_failures`](Self::arm_cas_failures), but the first
    /// `skip` calls to `compare_and_save_factor` behave normally. Lets a
    /// test lose the second swap of a two-swap flow.
    pub fn arm_cas_failures_after(&self, skip: usize, n: usize) {
        self.cas_skip_remaining
            .store(skip, std::sync::atomic::Ordering::SeqCst);
        self.cas_failures_remaining
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Make each swap loss armed by
    /// [`arm_cas_failures`](Self::arm_cas_failures) a real one: when it
    /// fires, `write` is first applied to the stored row, as another request
    /// writing between this one's read and its swap would. Without it a
    /// loss leaves the row as it was.
    pub fn arm_concurrent_write_on_lost_swap(
        &self,
        write: impl Fn(&FactorConfig) -> FactorConfig + Send + Sync + 'static,
    ) {
        *lock(&self.concurrent_write) = Some(Arc::new(write));
    }

    /// The first `skip` calls to `resolve_factor` behave normally, then the
    /// next `n` fail with [`MockStoreError::Unavailable`]: a store outage at a
    /// chosen point of a login.
    pub fn arm_resolve_failures_after(&self, skip: usize, n: usize) {
        self.resolve_skip_remaining
            .store(skip, std::sync::atomic::Ordering::SeqCst);
        self.resolve_failures_remaining
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Each `save_factor` from here on takes `delay` before it stores: a store
    /// that is still writing when a handler's own timeout ends. Waited on the
    /// runtime's clock, which a test pauses.
    pub fn arm_save_factor_delay(&self, delay: std::time::Duration) {
        *lock(&self.save_factor_delay) = Some(delay);
    }

    /// Each `save_factor` from here on fails with
    /// [`MockStoreError::Unavailable`] and stores nothing, after the delay
    /// that is armed.
    pub fn arm_save_factor_failure(&self) {
        self.fail_save_factor
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn take_armed_resolve_failure(&self) -> bool {
        use std::sync::atomic::Ordering::SeqCst;
        let dec = |a: &std::sync::atomic::AtomicUsize| {
            a.try_update(SeqCst, SeqCst, |v| v.checked_sub(1)).is_ok()
        };
        if dec(&self.resolve_skip_remaining) {
            return false;
        }
        dec(&self.resolve_failures_remaining)
    }
}

impl MockFactorStore {
    /// The user of the tenant whose stored passkeys hold the id. Without
    /// the `fido2` feature no passkey is typed, and none is registered
    /// through the service, so no user holds one.
    fn stored_fido2_holder(&self, tenant_id: &TenantId, credential_id: &[u8]) -> Option<UserId> {
        #[cfg(feature = "fido2")]
        {
            let prefix = format!("user:{tenant_id}:");
            let suffix = format!("::{}", FactorKind::Fido2.as_str());
            let configs = lock(&self.configs);
            for (key, config) in configs.iter() {
                let Some(user) = key
                    .strip_prefix(&prefix)
                    .and_then(|rest| rest.strip_suffix(&suffix))
                else {
                    continue;
                };
                let FactorConfig::Fido2(cfg) = config else {
                    continue;
                };
                if cfg
                    .credentials
                    .iter()
                    .any(|c| c.cred_id().as_slice() == credential_id)
                {
                    return UserId::try_new(user).ok();
                }
            }
        }
        #[cfg(not(feature = "fido2"))]
        let _ = (tenant_id, credential_id);
        None
    }
}

impl FactorStore for MockFactorStore {
    type Error = MockStoreError;

    async fn resolve_factor(
        &self,
        scope: &AuthnScope,
        kind: FactorKind,
    ) -> Result<Option<crate::authn::store::ResolvedFactor>, Self::Error> {
        if self.take_armed_resolve_failure() {
            return Err(MockStoreError::Unavailable);
        }
        for candidate in scope.resolution_chain() {
            let key = Self::config_key(&candidate, &kind);
            if let Some(cfg) = lock(&self.configs).get(&key).cloned() {
                return Ok(Some(crate::authn::store::ResolvedFactor {
                    config: cfg,
                    resolved_from: candidate,
                }));
            }
        }
        Ok(None)
    }

    async fn load_factor(
        &self,
        scope: &AuthnScope,
        kind: FactorKind,
    ) -> Result<Option<FactorConfig>, Self::Error> {
        #[cfg(test)]
        {
            use std::sync::atomic::Ordering;
            let left = self.blind_loads_remaining.load(Ordering::SeqCst);
            if left > 0 {
                self.blind_loads_remaining.store(left - 1, Ordering::SeqCst);
                return Ok(None);
            }
        }
        let key = Self::config_key(scope, &kind);
        Ok(lock(&self.configs).get(&key).cloned())
    }

    async fn save_factor(
        &self,
        scope: &AuthnScope,
        config: FactorConfig,
    ) -> Result<(), Self::Error> {
        let delay = *lock(&self.save_factor_delay);
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        if self
            .fail_save_factor
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(MockStoreError::Unavailable);
        }
        let key = Self::config_key(scope, &config.kind());
        lock(&self.configs).insert(key, config);
        Ok(())
    }

    async fn compare_and_save_factor(
        &self,
        scope: &AuthnScope,
        prior: &FactorConfig,
        updated: FactorConfig,
    ) -> Result<bool, Self::Error> {
        // Tests can pre-arm a sequence of CAS losses to drive the
        // retry/reload path without a real concurrent writer.
        let skip = self
            .cas_skip_remaining
            .load(std::sync::atomic::Ordering::SeqCst);
        if skip > 0 {
            self.cas_skip_remaining
                .store(skip - 1, std::sync::atomic::Ordering::SeqCst);
        }
        let remaining = if skip > 0 {
            0
        } else {
            self.cas_failures_remaining
                .load(std::sync::atomic::Ordering::SeqCst)
        };
        if remaining > 0 {
            self.cas_failures_remaining
                .store(remaining - 1, std::sync::atomic::Ordering::SeqCst);
            if let Some(write) = lock(&self.concurrent_write).clone() {
                let key = Self::config_key(scope, &prior.kind());
                lock(&self.configs)
                    .entry(key)
                    .and_modify(|stored| *stored = write(stored));
            }
            return Ok(false);
        }

        let key = Self::config_key(scope, &prior.kind());
        // The stored configuration and `prior` are compared as values, and
        // the write follows under the same lock, so the swap is one step.
        // `FactorConfig` has no `PartialEq`, so each side is turned into its
        // JSON value first; both are typed values of this build, so no row
        // can differ from `prior` by an older serialised shape, which is
        // what a store that keeps text has to guard against. A generation
        // counter would decide nothing here: `prior` carries no generation
        // to compare it with, and a store only needs one to guard a write
        // that is a second step after the comparison.
        // `serde_json::to_value` never fails for `FactorConfig` (no map-key
        // shape violations), so a `None` here is treated as a mismatch.
        let prior_json = serde_json::to_value(prior).ok();
        if prior_json.is_none() {
            return Ok(false);
        }
        let mut swapped = false;
        let updated_for_swap = updated.clone();
        lock(&self.configs).entry(key).and_modify(|stored| {
            if serde_json::to_value(&*stored).ok() == prior_json {
                *stored = updated_for_swap.clone();
                swapped = true;
            }
        });
        Ok(swapped)
    }

    async fn insert_factor_if_absent(
        &self,
        scope: &AuthnScope,
        config: FactorConfig,
    ) -> Result<bool, Self::Error> {
        let key = Self::config_key(scope, &config.kind());
        match lock(&self.configs).entry(key) {
            Entry::Vacant(v) => {
                v.insert(config);
                Ok(true)
            }
            Entry::Occupied(_) => Ok(false),
        }
    }

    /// One step under the claims lock: the id is taken when it is free, and
    /// the holder already there is the answer when it is not, so a refusal
    /// names its holder with no second read. A passkey stored without a
    /// claim (seeded directly) holds its id too, for the user it is stored
    /// for.
    async fn claim_fido2_credential(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<Fido2CredentialClaim, Self::Error> {
        if let Some(holder) = self.stored_fido2_holder(tenant_id, credential_id)
            && &holder != user_id
        {
            return Ok(Fido2CredentialClaim::HeldBy(holder));
        }
        let mut claims = lock(&self.fido2_claims);
        let key = (tenant_id.to_string(), credential_id.to_vec());
        let user = user_id.to_string();
        let holder = claims.entry(key).or_insert_with(|| user.clone());
        if *holder == user {
            return Ok(Fido2CredentialClaim::Claimed);
        }
        Ok(UserId::try_new(holder.as_str())
            .map_or(Fido2CredentialClaim::Refused, Fido2CredentialClaim::HeldBy))
    }

    async fn release_fido2_credential(
        &self,
        tenant_id: &TenantId,
        user_id: &UserId,
        credential_id: &[u8],
    ) -> Result<(), Self::Error> {
        let key = (tenant_id.to_string(), credential_id.to_vec());
        let mut claims = lock(&self.fido2_claims);
        if claims.get(&key).is_some_and(|u| *u == user_id.to_string()) {
            claims.remove(&key);
        }
        Ok(())
    }

    async fn available_methods(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
    ) -> Result<Vec<AuthMethod>, Self::Error> {
        note(&self.call_log, "available_methods");
        let mut out: Vec<AuthMethod> = lock(&self.methods)
            .get(user_id.to_string().as_str())
            .cloned()
            .unwrap_or_default();
        let scoped = lock(&self.scoped_methods);

        // Scoped storage: user-scope first, then tenant-scope. Only
        // enabled rows are returned.
        let user_key = AuthnScope::User {
            user_id: *user_id,
            tenant_id: *tenant_id,
        }
        .key();
        if let Some(rows) = scoped.get(&user_key) {
            out.extend(rows.iter().filter(|(_, en)| *en).map(|(m, _)| m.clone()));
        }

        let tenant_key = AuthnScope::Tenant(*tenant_id).key();
        if let Some(rows) = scoped.get(&tenant_key) {
            out.extend(rows.iter().filter(|(_, en)| *en).map(|(m, _)| m.clone()));
        }

        Ok(out)
    }

    async fn save_method(&self, scope: &AuthnScope, method: AuthMethod) -> Result<(), Self::Error> {
        if matches!(scope, AuthnScope::System) {
            // Consistent with the example backend: auth methods are a
            // tenant-or-user-scoped concept.
            return Err(MockStoreError::InvalidSystemMethod);
        }
        let key = scope.key();
        let mut scoped = lock(&self.scoped_methods);
        let entry = scoped.entry(key).or_default();
        if let Some(existing) = entry.iter_mut().find(|(m, _)| m.name == method.name) {
            *existing = (method, true);
        } else {
            entry.push((method, true));
        }
        Ok(())
    }

    async fn remove_method(&self, scope: &AuthnScope, name: &str) -> Result<(), Self::Error> {
        if matches!(scope, AuthnScope::System) {
            return Err(MockStoreError::InvalidSystemMethod);
        }
        if let Some(entry) = lock(&self.scoped_methods).get_mut(&scope.key()) {
            entry.retain(|(m, _)| m.name.as_ref() != name);
        }
        Ok(())
    }

    async fn set_method_enabled(
        &self,
        scope: &AuthnScope,
        name: &str,
        enabled: bool,
    ) -> Result<bool, Self::Error> {
        if matches!(scope, AuthnScope::System) {
            return Err(MockStoreError::InvalidSystemMethod);
        }
        if let Some(entry) = lock(&self.scoped_methods).get_mut(&scope.key()) {
            for (m, en) in entry.iter_mut() {
                if m.name.as_ref() == name {
                    *en = enabled;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

/// Assemble a ready-to-login [`RequestAuthnService`](crate::authn::service::RequestAuthnService)
/// holding a single password-authenticated user under tenant `"t1"`.
///
/// The handle carries an empty [`AuditContext`](crate::authn::event::AuditContext)
/// through [`RequestAudit::for_test`](crate::authn::RequestAudit::for_test),
/// which is the honest fixture for a test whose subject is not the client:
/// the rows it writes record no address and say so. Tests about the address
/// itself derive their own handle with
/// [`with_audit_context`](crate::authn::service::AuthnService::with_audit_context),
/// which this one derefs to.
///
/// Use this in tests whose subject is the surface around login (lockout,
/// session id rotation, custom-data limits) rather than the factor-chain
/// composition itself. The user id and identifier are taken separately so
/// tests can assert on both: `user_label` drives the deterministic UUID v5
/// via [`crate::testing::user_record`], while `identifier` is the
/// human-readable login string (e.g. an email).
///
/// ```
/// use axess_core::authn::{FactorCredential, FactorOutcome, LoginOutcome};
/// use axess_core::testing::{mock_authn::make_password_service, test_session};
///
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let service = make_password_service("u1", "alice@example.com", "hunter2");
/// let session = test_session();
///
/// let login = service.begin_login("alice@example.com", "t1", &session).await?;
/// assert!(matches!(login, LoginOutcome::FactorRequired(_)));
/// let password = FactorCredential::Password("hunter2".into());
/// let outcome = service.verify_factor(&password, &session).await?;
/// assert!(matches!(outcome, FactorOutcome::Authenticated));
/// # Ok(())
/// # }
/// ```
///
/// The service, its identity store and the records run on the system
/// clock; [`make_password_service_on`] builds the same on a test's clock.
pub fn make_password_service(
    user_label: &str,
    identifier: &str,
    password: &str,
) -> crate::authn::service::RequestAuthnService<MockIdentityStore, MockFactorStore> {
    make_password_service_on(
        Arc::new(axess_clock::SystemClock),
        user_label,
        identifier,
        password,
    )
}

/// [`make_password_service`] on `clock`: the user and tenant records are
/// stamped at its time, and the identity store and the service read it.
pub fn make_password_service_on(
    clock: Arc<dyn axess_clock::Clock>,
    user_label: &str,
    identifier: &str,
    password: &str,
) -> crate::authn::service::RequestAuthnService<MockIdentityStore, MockFactorStore> {
    use crate::authn::RequestAudit;
    use crate::authn::event::AuditContext;
    use crate::authn::factor::{PasswordConfig, PasswordRules, ZeroizedString};
    use crate::authn::service::AuthnService;
    use crate::testing::{tenant_record_at, user_record_at};
    use axess_clock::Clock;

    let mut user = user_record_at(user_label, "t1", clock.now());
    user.identifier = identifier.into();
    user.display_name = identifier.into();
    let tenant = tenant_record_at("t1", clock.now());
    let scope = AuthnScope::User {
        tenant_id: tenant.id,
        user_id: user.id,
    };

    let pw_config = FactorConfig::Password(PasswordConfig {
        hash: ZeroizedString::new(axess_factors::generate_password_hash(password)),
        rules: PasswordRules::default(),
        password_id: None,
    });

    let user_id = user.id;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(tenant)
        .with_user(user);
    let factors = MockFactorStore::new()
        .with_factor(scope.clone(), pw_config)
        .with_method(
            &user_id,
            AuthMethod::sequential("password", vec![FactorKind::Password], scope),
        );

    AuthnService::builder(identity, factors)
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}
