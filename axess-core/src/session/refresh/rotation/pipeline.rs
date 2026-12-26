//! The one refresh entry point, [`Refresh`], and what it checks beyond the
//! token itself: the tenant, the account-status predicate a caller
//! supplies, the device gate and the device binding.

use super::super::store::{RefreshTokenStore, RotationOutcome};
use super::super::types::{RefreshError, RefreshToken, RefreshTokenConfig};
use super::{
    IssueRequest, Minting, build_refresh_token, build_refresh_token_for, family_of,
    handle_revoked_reuse, locate,
};
#[cfg(feature = "device")]
use crate::authn::ids::DeviceId;
use crate::authn::ids::{TenantId, UserId};
use crate::session::data::{AuthState, SessionData};
use axess_clock::Timestamp;
use axess_rng::SecureRng;
#[cfg(feature = "device")]
use checks::check_device;
use checks::{check_binding, check_expiry, check_revoked, check_status, check_tenant};
#[cfg(feature = "device-keys")]
use checks::{check_device_looked_at, check_key};
use std::future::Future;
#[cfg(feature = "device")]
use std::pin::Pin;

mod checks;

/// The device check a refresh runs on a token that carries a device id: the
/// device must exist, not be `Revoked`, and be unowned or owned by the
/// token's user. Implemented by the device-store gate of
/// [`Refresh::device_store`]. Only with the `device` feature, which carries
/// the device store.
#[cfg(feature = "device")]
pub(in crate::session::refresh) trait DeviceGate: Send + Sync {
    /// Refuse the refresh when the token's device may no longer refresh for
    /// `user`. A device that passes answers whether it holds a device key:
    /// such a device refreshes only where the key is checked.
    fn check<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        user: &'a UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Keyed, DeviceRefusal>> + Send + 'a>>;
}

/// Whether the device a refresh checked holds a device key.
#[cfg(feature = "device")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::session::refresh) struct Keyed(pub(in crate::session::refresh) bool);

/// The key check a refresh runs on a token that carries a device id, when it
/// was given the device-key service: a device that has a key refreshes only
/// with a proof by it. Implemented by the gate of `Refresh::device_key`.
#[cfg(feature = "device-keys")]
pub(in crate::session::refresh) trait KeyGate: Send + Sync {
    /// The thumbprint of the key the caller proved, `None` when the device
    /// has no key and so is held to none.
    fn prove<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Option<KeyBound>, KeyRefusal>> + Send + 'a>>;
}

/// The key a refresh proved.
#[cfg(feature = "device-keys")]
pub(in crate::session::refresh) type KeyBound = crate::device_key::KeyThumbprint;

/// Why a [`KeyGate`] refused.
#[cfg(feature = "device-keys")]
pub(in crate::session::refresh) enum KeyRefusal {
    /// The proof is the key's and answers a challenge that is not current:
    /// the text of the challenge to sign.
    Required(String),
    /// No proof, or one that is not the key's.
    Invalid,
    /// The device is revoked or no longer exists.
    Ended,
    /// The device store could not answer; carries its message.
    Store(String),
}

/// Why a [`DeviceGate`] refused.
#[cfg(feature = "device")]
pub(in crate::session::refresh) enum DeviceRefusal {
    /// The device is revoked or no longer exists.
    Revoked,
    /// The device belongs to another user than the token's.
    OtherOwner,
    /// The device store could not answer; carries its message.
    Store(String),
}

/// A refresh of a session from a refresh token: the one entry point.
///
/// Build it with [`new`](Self::new), which takes the token, the tenant the
/// request belongs to and the account-status predicate, add the checks the
/// request needs ([`device_info`](Self::device_info),
#[cfg_attr(feature = "device", doc = "[`device_store`](Self::device_store)),")]
#[cfg_attr(not(feature = "device"), doc = "`device_store`),")]
/// and [`run`](Self::run) it. A route
/// that really serves every tenant builds it with
/// [`any_tenant`](Self::any_tenant) instead, which says so:
///
#[cfg_attr(
    all(feature = "testing", feature = "memory", feature = "device"),
    doc = "```"
)]
#[cfg_attr(
    not(all(feature = "testing", feature = "memory", feature = "device")),
    doc = "```ignore"
)]
/// use axess_core::authn::IdentityLookup;
/// use axess_core::session::refresh::Refresh;
/// # use axess_core::device::MemoryDeviceStore;
/// # use axess_core::session::refresh::{IssueRequest, RefreshTokenConfig, issue_refresh_token};
/// # use axess_core::testing::{
/// #     MemoryRefreshTokenStore, MockClock, MockIdentityStore, MockRng, user_record_at,
/// # };
/// # use std::sync::Arc;
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let (now, rng) = (MockClock::reference_time(), MockRng::new(7));
/// # let alice = user_record_at("alice", "acme", now);
/// # let identity = MockIdentityStore::new().with_user(alice.clone());
/// # let clock = Arc::new(MockClock::at_reference());
/// # let refresh_store = MemoryRefreshTokenStore::new().with_clock(clock);
/// # let devices = MemoryDeviceStore::new();
/// # let config = RefreshTokenConfig { hash_pepper: Some(vec![7; 32].into()), ..Default::default() };
/// # let (tenant, fingerprint) = (alice.tenant_id, "laptop");
/// # let request = IssueRequest {
/// #     user_id: &alice.id, tenant_id: &alice.tenant_id, device_info: Some(fingerprint.into()), device_id: None,
/// #     tenant_provider: None,
/// # };
/// # let (plaintext, _) = issue_refresh_token(request, &config, &refresh_store, &rng, now).await?;
///
/// // `identity` is the application's IdentityStore.
/// let identity = &identity;
/// let (session, rotated) = Refresh::new(&plaintext, &tenant, |user_id| {
///         let user_id = *user_id;
///         async move {
///             identity
///                 .account_status(&user_id)
///                 .await
///                 // `effective_at` ends a timed suspension whose `until` has passed.
///                 .map(|status| status.effective_at(now).allows_login())
///                 .unwrap_or(false) // fail closed on store errors
///         }
///     })
///     .device_info(Some(fingerprint))
///     .device_store(&devices)
///     .run(&refresh_store, &config, &rng, now)
///     .await?;
/// assert!(session.auth_state.is_authenticated());
/// assert!(rotated.is_some(), "the client's next token");
/// # Ok(())
/// # }
/// ```
///
/// # Order of the checks
///
/// The config is checked; the token is located under the current pepper,
/// then the previous one; a token of another tenant than
/// [`new`](Self::new)'s is [`RefreshError::NotFound`]; a revoked
/// token takes the reuse response (a rotated-out token revokes its family);
/// an expired token is [`RefreshError::Expired`]; the status predicate
/// refuses with [`RefreshError::AccountInactive`]; the device gate refuses
/// with [`RefreshError::DeviceRevoked`], [`RefreshError::DeviceMismatch`] (a
/// device of another user) or [`RefreshError::DeviceStore`]; the device
/// binding refuses with [`RefreshError::DeviceMismatch`]; the key check
/// comes last, because it is the one that consumes something (a proof that
/// stands replaces the device's challenge): a device that holds a key
/// refuses with [`RefreshError::KeyCheckMissing`] when the refresh was not
/// given the key service (and, with the `device-keys` feature, so does any
/// token that names a device when the refresh was given neither the device
/// store nor the key service), with [`RefreshError::KeyProofRequired`] for
/// the key's proof over a challenge that is not the current one, and with
/// [`RefreshError::KeyProofInvalid`] for no proof or one that is not the
/// key's; then the session is built and the token rotated (or, without
/// rotation, re-stored under the current pepper when it was found under the
/// previous one).
///
/// Every refusal before the rotation leaves the token as it was (an
/// inactive account's family is kept for a later reactivation), with two
/// exceptions that are compromise signals and revoke the token's family: a
/// revoked token that comes back, and [`RefreshError::KeyProofInvalid`],
/// the token of a keyed device presented without its key.
///
/// `Revoked` runs first so a compromise signal on a revoked token still
/// triggers the family revocation even for an inactive account. The status
/// check runs before the device checks, so a holder with both a mismatched
/// device and an inactive account learns only that the account is refused.
///
/// # What the caller still owes
///
/// The returned `SessionData` is `Authenticated` but registered with no
/// [`SessionRegistry`](crate::session::store::SessionRegistry): a caller
/// that uses one registers the new session before answering, or
/// `invalidate_user` cannot reach it, and registers it with the
/// [`Admission`](crate::session::store::Admission) of the `now` it gave
/// `run`, read from the same clock. The status and device checks run
/// before the rotation, so an ending of the user's sessions (a suspension,
/// a sign-out everywhere) can land between them and the registration; the
/// registry then refuses the session, whose checks ran before the ending.
/// A registration with
/// [`Admission::immediate`](crate::session::store::Admission::immediate)
/// takes the registration as the time of the checks, and is not refused.
///
/// A revocation of the token itself that lands between its load and the
/// rotation is caught by the rotation, which revokes the parent only while
/// it is live. With rotation off nothing is written, so a revocation that
/// lands between the load and the return is not caught: the refresh still
/// yields its session, which the registry refuses only where the user's
/// sessions were ended too, as a suspension ends them after it revokes the
/// user's tokens.
///
/// # The device a token names
///
/// A refresh must say what it does about the device a token names before it
/// can [`run`](Self::run): there is no default. Give it the device store
#[cfg_attr(feature = "device", doc = "([`device_store`](Self::device_store)),")]
#[cfg_attr(not(feature = "device"), doc = "(`device_store`),")]
/// which refuses a revoked device,
/// a device of another user and, where the key is not checked too, a device
/// that holds a key; or write [`without_device_check`](Self::without_device_check),
/// which says at the call site that a token naming a device is refreshed
/// without looking at the device. A refresh that says neither does not
/// compile. With the `device-keys` feature a refresh that looks at neither
/// the device nor its key cannot tell a keyed device from another, so it
/// refuses a token that names a device unless it is built with
/// [`without_device_or_key_check`](Self::without_device_or_key_check).
pub struct Refresh<'a, F, D = DeviceCheckUndecided> {
    plaintext: &'a str,
    tenant: Option<&'a TenantId>,
    device_info: Option<&'a str>,
    #[cfg(feature = "device")]
    device: Option<Box<dyn DeviceGate + 'a>>,
    #[cfg(feature = "device-keys")]
    key: Option<Box<dyn KeyGate + 'a>>,
    /// Set by [`without_device_or_key_check`](Self::without_device_or_key_check):
    /// a token that names a device refreshes with neither gate.
    #[cfg(feature = "device-keys")]
    unchecked_device: bool,
    status: F,
    decided: std::marker::PhantomData<D>,
}

/// The state of a [`Refresh`] that has not said what it does about the
/// device a token names. It cannot run.
#[derive(Debug, Clone, Copy)]
pub struct DeviceCheckUndecided(());

/// The state of a [`Refresh`] that has said what it does about the device a
/// token names: it was given the device store, or the named opt-out.
#[derive(Debug, Clone, Copy)]
pub struct DeviceCheckDecided(());

impl<'a, F, D> Refresh<'a, F, D> {
    /// The same refresh, with its choice about devices made.
    fn decided(self) -> Refresh<'a, F, DeviceCheckDecided> {
        Refresh {
            plaintext: self.plaintext,
            tenant: self.tenant,
            device_info: self.device_info,
            #[cfg(feature = "device")]
            device: self.device,
            #[cfg(feature = "device-keys")]
            key: self.key,
            #[cfg(feature = "device-keys")]
            unchecked_device: self.unchecked_device,
            status: self.status,
            decided: std::marker::PhantomData,
        }
    }
}

impl<'a, F> Refresh<'a, F> {
    /// Refresh without looking at the device the token names.
    ///
    /// The named opt-out from the device check, for a deployment whose
    /// tokens name no device or that has no device store to ask. What it
    /// gives up, for a token that does name a device: the device is not
    /// loaded, so a revoked or purged device still refreshes and a device
    /// another user owns still refreshes.
    ///
    /// With the `device-keys` feature such a token still refreshes only
    /// where its key can be checked: given the key service
    /// (`Refresh::device_key`), a device that holds a key is held to it;
    /// without it, the refresh cannot tell whether the device holds a key
    /// and refuses the token with [`RefreshError::KeyCheckMissing`]. Without
    /// the feature the device is not looked at, key or none.
    pub fn without_device_check(self) -> Refresh<'a, F, DeviceCheckDecided> {
        self.decided()
    }

    /// Refresh without looking at the device the token names, or at its key.
    ///
    /// The named opt-out from both checks, for a deployment with device keys
    /// that refreshes a token naming a device with neither the device store
    /// nor the key service to ask. What it gives up, for such a token: the
    /// device is not loaded, so a revoked or purged device still refreshes
    /// and so does a device another user owns, and a device that holds a key
    /// refreshes into a session that is not bound to the key. A refresh
    /// built this way is the one place a token that names a device is
    /// refreshed unchecked. Without the `device-keys` feature there is no
    /// key to check, and this is
    /// [`without_device_check`](Self::without_device_check).
    pub fn without_device_or_key_check(self) -> Refresh<'a, F, DeviceCheckDecided> {
        #[cfg(feature = "device-keys")]
        let this = Self {
            unchecked_device: true,
            ..self
        };
        #[cfg(not(feature = "device-keys"))]
        let this = self;
        this.decided()
    }
}

impl<'a, F> Refresh<'a, F> {
    /// A refresh of the session `plaintext` (the refresh token the client
    /// presented) for a request that belongs to `tenant` (a host name, a path
    /// segment), gated by `status_check(&user_id)`: a `false` refuses with
    /// [`RefreshError::AccountInactive`] without rotating.
    ///
    /// A token of another tenant answers [`RefreshError::NotFound`] before
    /// anything else is read or written, exactly as an unknown token does,
    /// so a token cannot be redeemed against a tenant it was not issued for.
    ///
    /// Pass a predicate that reads the account's status (suspended,
    /// terminated) from the application's identity store and fails closed
    /// on its errors. A caller that really has nothing to consult (its
    /// route is gated upstream) passes `|_| async { true }` and says so.
    ///
    /// # Example
    ///
    /// A token of tenant `acme`, presented to another tenant and then to
    /// its own:
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::session::refresh::{Refresh, RefreshError};
    /// # use axess_core::session::refresh::{IssueRequest, RefreshTokenConfig, issue_refresh_token};
    /// # use axess_core::testing::{MemoryRefreshTokenStore, MockClock, MockRng, user_record_at};
    /// # use std::sync::Arc;
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (now, rng) = (MockClock::reference_time(), MockRng::new(7));
    /// # let alice = user_record_at("alice", "acme", now);
    /// # let other_tenant = axess_identity::testing::tenant("example");
    /// # let clock = Arc::new(MockClock::at_reference());
    /// # let refresh_store = MemoryRefreshTokenStore::new().with_clock(clock);
    /// # let config = RefreshTokenConfig { hash_pepper: Some(vec![7; 32].into()), ..Default::default() };
    /// # let request = IssueRequest {
    /// #     user_id: &alice.id, tenant_id: &alice.tenant_id, device_info: None, device_id: None,
    /// #     tenant_provider: None,
    /// # };
    /// # let (plaintext, _) = issue_refresh_token(request, &config, &refresh_store, &rng, now).await?;
    ///
    /// let refused = Refresh::new(&plaintext, &other_tenant, |_| async { true })
    ///     .without_device_check()
    ///     .run(&refresh_store, &config, &rng, now)
    ///     .await;
    /// assert!(matches!(refused, Err(RefreshError::NotFound)));
    ///
    /// let (session, rotated) = Refresh::new(&plaintext, &alice.tenant_id, |_| async { true })
    ///     .without_device_check()
    ///     .run(&refresh_store, &config, &rng, now)
    ///     .await?;
    /// assert!(session.auth_state.is_authenticated());
    /// let (next_plaintext, _) = rotated.ok_or("rotation is on")?;
    /// assert_ne!(next_plaintext, plaintext);
    ///
    /// // A token refreshes once.
    /// let again = Refresh::new(&plaintext, &alice.tenant_id, |_| async { true })
    ///     .without_device_check()
    ///     .run(&refresh_store, &config, &rng, now)
    ///     .await;
    /// assert!(matches!(again, Err(RefreshError::Revoked)));
    /// # Ok(())
    /// # }
    /// ```
    pub fn new<Fut>(plaintext: &'a str, tenant: &'a TenantId, status_check: F) -> Self
    where
        F: FnOnce(&UserId) -> Fut,
        Fut: Future<Output = bool>,
    {
        Self {
            plaintext,
            tenant: Some(tenant),
            device_info: None,
            #[cfg(feature = "device")]
            device: None,
            #[cfg(feature = "device-keys")]
            key: None,
            #[cfg(feature = "device-keys")]
            unchecked_device: false,
            status: status_check,
            decided: std::marker::PhantomData,
        }
    }

    /// [`new`](Self::new) for a route that serves every tenant: the token's
    /// own tenant is not compared with the request's, so a token issued to
    /// any tenant is redeemed here. The opt-out of the tenant check; use it
    /// only where the token alone names the tenant (a single-tenant
    /// deployment, a tenant-less host) and say so.
    pub fn any_tenant<Fut>(plaintext: &'a str, status_check: F) -> Self
    where
        F: FnOnce(&UserId) -> Fut,
        Fut: Future<Output = bool>,
    {
        Self {
            plaintext,
            tenant: None,
            device_info: None,
            #[cfg(feature = "device")]
            device: None,
            #[cfg(feature = "device-keys")]
            key: None,
            #[cfg(feature = "device-keys")]
            unchecked_device: false,
            status: status_check,
            decided: std::marker::PhantomData,
        }
    }
}

impl<'a, F, D> Refresh<'a, F, D> {
    /// The device fingerprint the request presents. A token issued with a
    /// device binding refreshes only for a matching one
    /// ([`RefreshError::DeviceMismatch`] otherwise); the replacement token
    /// carries the binding on.
    pub fn device_info(mut self, device_info: Option<&'a str>) -> Self {
        self.device_info = device_info;
        self
    }

    /// Set the key gate; kept to this module tree so the only way in is
    /// `Refresh::device_key`.
    #[cfg(feature = "device-keys")]
    pub(in crate::session::refresh) fn key_gate(mut self, gate: Box<dyn KeyGate + 'a>) -> Self {
        self.key = Some(gate);
        self
    }

    /// Check, before anything is rotated, the device a token was issued to,
    /// against the gate the device-check module builds.
    #[cfg(feature = "device")]
    pub(in crate::session::refresh) fn device_gate(
        mut self,
        gate: Box<dyn DeviceGate + 'a>,
    ) -> Refresh<'a, F, DeviceCheckDecided> {
        self.device = Some(gate);
        self.decided()
    }
}

impl<'a, F> Refresh<'a, F, DeviceCheckDecided> {
    /// Validate the token, run the checks, and produce the new session, with
    /// the replacement token when rotation is on (the old token is then
    /// revoked atomically with the replacement's insert). See the
    /// [type-level documentation](Self) for the order of the checks.
    ///
    /// # Errors
    ///
    /// Every [`RefreshError`] the checks above name, [`RefreshError::InvalidConfig`]
    /// for a configuration that fails
    /// [`RefreshTokenConfig::validate`], and [`RefreshError::Store`] when the
    /// token store fails.
    pub async fn run<S, Fut>(
        self,
        store: &S,
        config: &RefreshTokenConfig,
        rng: &impl SecureRng,
        now: Timestamp,
    ) -> Result<(SessionData, Option<(String, RefreshToken)>), RefreshError<S::Error>>
    where
        S: RefreshTokenStore,
        F: FnOnce(&UserId) -> Fut,
        Fut: Future<Output = bool>,
    {
        config.check()?;
        config
            .validate_device_info(self.device_info.is_some())
            .map_err(RefreshError::InvalidConfig)?;
        let found = locate(self.plaintext, store, config)
            .await
            .map_err(RefreshError::Store)?
            .ok_or(RefreshError::NotFound)?;
        let stored_under = found.stored_under(config);
        let under_previous_pepper = found.under_previous_pepper;
        let record = found.record;

        check_tenant(&record, self.tenant)?;
        check_revoked(&record, store, config, now).await?;
        check_expiry(&record, config, now)?;
        check_status(&record, self.status).await?;
        #[cfg(feature = "device")]
        let keyed = check_device(&record, self.device.as_deref()).await?;
        // A build that cannot check a key refreshes no keyed device's token.
        #[cfg(all(feature = "device", not(feature = "device-keys")))]
        if keyed.0 {
            return Err(RefreshError::KeyCheckMissing);
        }
        let child_device_info = check_binding(&record, self.device_info, stored_under, config)?;
        #[cfg(feature = "device-keys")]
        check_device_looked_at(
            &record,
            self.device.is_some() || self.key.is_some(),
            self.unchecked_device,
        )?;
        // Last of the checks, because it is the one that consumes something:
        // a proof that stands replaces the device's challenge.
        #[cfg(feature = "device-keys")]
        let proven_key = check_key(&record, self.key.as_deref(), keyed, store, now).await?;

        #[cfg(not(feature = "device-keys"))]
        let session = session_for(&record);
        #[cfg(feature = "device-keys")]
        let session = bound_to(session_for(&record), &record, proven_key, now);
        let Some((new_plaintext, new_record)) = replacement_for(
            self.plaintext,
            config,
            rng,
            now,
            &record,
            child_device_info,
            under_previous_pepper,
        ) else {
            return Ok((session, None));
        };
        rotate(store, config, now, &record, &new_record).await?;

        Ok((
            session,
            config.rotation.then_some((new_plaintext, new_record)),
        ))
    }
}

/// The session a refresh builds, bound to the key the refresh proved.
#[cfg(feature = "device-keys")]
fn bound_to(
    mut session: SessionData,
    record: &RefreshToken,
    proven: Option<KeyBound>,
    now: Timestamp,
) -> SessionData {
    if let (Some(thumbprint), Some(device_id)) = (proven, record.device_id) {
        session.key_binding = Some(crate::device_key::SessionKeyBinding {
            owner: record.user_id,
            tenant_id: record.tenant_id,
            device_id,
            thumbprint,
            bound_at: now,
        });
    }
    session
}

/// Build session data from the token's user/tenant. user_id/tenant_id
/// are typed at the trait surface; the RefreshTokenStore trait promises
/// validated values come back.
fn session_for(record: &RefreshToken) -> SessionData {
    let session = SessionData {
        version: crate::session::data::SESSION_DATA_VERSION,
        auth_state: AuthState::Authenticated {
            user_id: record.user_id,
            tenant_id: record.tenant_id,
            // The authentication the token descends from, not the refresh:
            // a 29-day-old token must not yield a session that passes
            // "recent login", nor one whose absolute age cap starts again.
            authn_time: record.authenticated_at(),
            signed_in_at: record.authenticated_at(),
            // Refresh-token rotation re-establishes the same authn level
            // implicitly; no per-factor record carried across rotation.
            factors_completed: Vec::new(),
            impersonator: None,
            ldap_groups: None,
            assurance: Vec::new(),
        },
        fingerprint: None,
        // Rotated session inherits the device link from the token
        // record. Without this, refresh-driven session resumption would
        // appear as a "device-less" session and the layer would re-resolve
        // it from request headers; typically yielding the same id, but
        // an unnecessary round-trip and a lost association on the gap.
        device_id: record.device_id,
        // A refresh token record says which device it was issued to, not
        // that this request proved it; the next request resolves it again.
        device_proven: false,
        device_key: None,
        key_proven: false,
        key_binding: None,
        custom: serde_json::Value::default(),
        revision: 0,
        touched_at: None,
        ending: None,
    };
    #[cfg(feature = "oauth")]
    let session = with_login_tenant(session, record);
    session
}

/// `session` with the login's tenant provider, as the login's session
/// recorded it: the helpers of `oauth_for_session` then read that provider
/// and no other. An empty name writes a record that does not read, which
/// refuses them all, never a quiet fallback to a global provider of the same
/// name.
#[cfg(feature = "oauth")]
fn with_login_tenant(mut session: SessionData, record: &RefreshToken) -> SessionData {
    if let Some(provider) = &record.tenant_provider {
        crate::session::data::set_login_tenant(
            &mut session.custom,
            crate::session::data::login_tenant_record(provider, &record.tenant_id),
        );
    }
    session
}

/// The record the client holds from here on. With rotation, a fresh
/// token replaces the one presented. Without it the token stays, except
/// that one found under the previous pepper is re-stored under the
/// current one with the same plaintext, so the client keeps its token
/// and the chain survives the previous pepper being dropped; the
/// client is handed nothing, since it has nothing to change.
fn replacement_for(
    plaintext: &str,
    config: &RefreshTokenConfig,
    rng: &impl SecureRng,
    now: Timestamp,
    record: &RefreshToken,
    child_device_info: Option<String>,
    under_previous_pepper: bool,
) -> Option<(String, RefreshToken)> {
    if config.rotation {
        Some(build_refresh_token(
            child_of(record, child_device_info),
            config,
            rng,
            now,
            Some(record.authenticated_at()),
        ))
    } else if under_previous_pepper {
        let (plaintext, mut moved) = build_refresh_token_for(
            plaintext.to_string(),
            child_of(record, child_device_info),
            config,
            rng,
            now,
            Some(record.authenticated_at()),
        );
        // A change of key, not a new grant: the token ends when it was due
        // to, however often a pepper rotation re-stores it.
        moved.expires_at = record.expires_at;
        Some((plaintext, moved))
    } else {
        None
    }
}

/// Atomically revoke old + insert new in a single backend transaction so
/// a mid-rotation crash never leaves the user both un-rotated and
/// un-authenticated. Without rotation, a parent that a parallel refresh has
/// already re-stored under the current pepper is a success too: that row
/// serves the client, which is handed nothing.
async fn rotate<S: RefreshTokenStore>(
    store: &S,
    config: &RefreshTokenConfig,
    now: Timestamp,
    record: &RefreshToken,
    new_record: &RefreshToken,
) -> Result<(), RefreshError<S::Error>> {
    match store
        .rotate_token(&record.id, new_record)
        .await
        .map_err(RefreshError::Store)?
    {
        RotationOutcome::Rotated => {}
        RotationOutcome::ParentAlreadyRevoked => {
            // A parallel refresh (or a revocation) got to the parent first.
            // Without rotation the parallel refresh stored this very token
            // under the current pepper, and that row serves the client; a
            // parent revoked by anything else takes the reuse response.
            if !config.rotation
                && let Some(current) = store
                    .find_token(&new_record.token_hash)
                    .await
                    .map_err(RefreshError::Store)?
                && !current.revoked
            {
                return Ok(());
            }
            // Re-read the parent for the reason and the time: the copy in
            // hand was loaded while it was still live. Only what the store
            // says is acted on. A failed re-read is a store error, a row
            // that is gone is an unknown token, and a row still live is a
            // rotation this node cannot see yet (a replica behind the
            // writer); none of those is evidence of theft, and a synthesised
            // "rotated" record would revoke the family on a store blip.
            let current = store
                .find_token(&record.token_hash)
                .await
                .map_err(RefreshError::Store)?
                .ok_or(RefreshError::NotFound)?;
            if !current.revoked {
                return Err(RefreshError::ConcurrentRefresh);
            }
            return Err(handle_revoked_reuse(&current, store, config, now).await);
        }
    }
    Ok(())
}

/// What the token that replaces `record` is built from: the same user,
/// tenant and device, `device_info` (the binding as the replacement should
/// store it), and the family of `record` (or the one its id names, for a
/// token stored without one). The one place a record joins a family.
fn child_of(record: &RefreshToken, device_info: Option<String>) -> Minting<'_> {
    Minting {
        request: IssueRequest {
            user_id: &record.user_id,
            tenant_id: &record.tenant_id,
            device_info,
            device_id: record.device_id,
            tenant_provider: record.tenant_provider.clone(),
        },
        family: Some(family_of(record)),
    }
}
