//! FIDO2/WebAuthn ceremony methods on [`AuthnService`].

use super::{AuthnService, RequestAuthnService, outcomes::FactorOutcome};
use crate::authn::{
    error::AuthnError,
    factor::{FactorConfig, FactorCredential, FactorKind},
    ids::{TenantId, UserId},
    store::{FactorStore, IdentityStore},
    types::AuthnScope,
};
use crate::session::age::is_within;
use crate::session::extractor::AuthSession;

/// Bound on compare-and-swap retries when updating a user's passkey list.
const MAX_PASSKEY_UPDATE_ATTEMPTS: usize = 8;

// ── FIDO2 ceremony session keys ──────────────────────────────────────────────

mod deletion;
mod discoverable;
mod enrolment_gate;
mod registration;

pub use discoverable::DiscoverableLogin;

pub(crate) mod fido2_keys {
    pub const AUTH_STATE: &str = crate::session::data::FIDO2_AUTH_STATE_KEY;
    pub const REG_STATE: &str = "axess.fido2.reg_state";
    pub const DISC_STATE: &str = "axess.fido2.disc_state";
    /// When the authentication ceremony began; paired with [`AUTH_STATE`].
    pub const AUTH_STARTED: &str = crate::session::data::FIDO2_AUTH_STARTED_KEY;
    /// When the registration ceremony began; paired with [`REG_STATE`].
    pub const REG_STARTED: &str = "axess.fido2.reg_started";
    /// When the discoverable ceremony began; paired with [`DISC_STATE`].
    pub const DISC_STARTED: &str = "axess.fido2.disc_started";

    /// The timestamp key that belongs to a ceremony state key. Each ceremony
    /// has its own, so starting one never refreshes the timeout of stale
    /// state another one left behind.
    pub fn started_key(state_key: &str) -> &'static str {
        match state_key {
            AUTH_STATE => AUTH_STARTED,
            REG_STATE => REG_STARTED,
            _ => DISC_STARTED,
        }
    }
}

/// Whether a passwordless login can begin `method`: it can be run as defined,
/// and its first step accepts a passkey.
fn begins_with_passkey(method: &crate::authn::store::AuthMethod) -> bool {
    method.is_complete()
        && method
            .steps
            .first()
            .is_some_and(|step| step.accepts(&FactorKind::Fido2))
}

/// What a discoverable begin keeps in the session for its finish: the
/// ceremony state and the tenant it was begun for.
///
/// One value, so the state is never without its tenant: requests that share
/// a session merge their writes value by value, and a tenant under a key of
/// its own could be taken by one while another wrote the state.
#[derive(serde::Serialize, serde::Deserialize)]
struct DiscoverableInFlight {
    /// `None` for a ceremony begun for no tenant, written as `null`: a value
    /// without the member does not read.
    #[serde(deserialize_with = "Option::deserialize")]
    tenant: Option<TenantId>,
    state: webauthn_rs::prelude::DiscoverableAuthentication,
}

/// What `prepare_factor` keeps in the session for the FIDO2 step of a login or
/// a step-up: the ceremony state and whose login it was issued in.
///
/// One value, so the challenge names its user wherever it comes to lie:
/// requests that share a session merge their writes value by value, and a
/// challenge is answered with the keys of the user it was issued to, so it
/// must verify in no other user's login.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct StepInFlight {
    pub(super) user: UserId,
    pub(super) tenant: TenantId,
    pub(super) state: axess_factors::fido2::Fido2Authentication,
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The FIDO2 provider attached now. With none attached, an error says
    /// what it was `needed_for`, as an LDAP factor with no directory does:
    /// providers are installed and removed at run time, so no build can
    /// refuse a service that has none.
    pub(super) fn fido2_provider(
        &self,
        needed_for: &'static str,
    ) -> Option<std::sync::Arc<std::sync::Arc<dyn axess_factors::fido2::Fido2Provider>>> {
        let provider = self.inner.fido2.load_full();
        if provider.is_none() {
            tracing::error!(needed_for, "FIDO2 is used but no Fido2Provider is attached");
        }
        provider
    }

    /// Apply `mutate` to the user's stored passkey list and persist the
    /// result with a compare-and-swap, so two concurrent updates (two
    /// registrations, a registration racing a deletion, a counter update
    /// racing either) never overwrite one another. A lost swap reloads and
    /// re-applies `mutate` to the fresh list, up to
    /// [`MAX_PASSKEY_UPDATE_ATTEMPTS`] times.
    ///
    /// `mutate` returns `None` to abandon the update (nothing is written and
    /// `Ok(None)` is returned) or `Some(value)` to commit. A failed read or
    /// write is an error, never an empty list.
    async fn update_fido2_credentials<R>(
        &self,
        user_scope: &AuthnScope,
        mutate: impl Fn(&mut Vec<crate::authn::factor::Fido2Credential>) -> Option<R>,
    ) -> Result<Option<R>, AuthnError<I::Error>> {
        for _ in 0..MAX_PASSKEY_UPDATE_ATTEMPTS {
            let prior = self
                .inner
                .factors
                .load_factor(user_scope, FactorKind::Fido2)
                .await
                .map_err(AuthnError::Store)?;
            let mut credentials = match &prior {
                Some(FactorConfig::Fido2(cfg)) => cfg.credentials.clone(),
                // A row stored under the Fido2 kind that is not a Fido2
                // config cannot be swapped (the insert below only creates
                // an absent row), so every attempt would lose and end as
                // "kept changing". Say what is wrong instead.
                Some(_) => {
                    return Err(AuthnError::Internal(
                        "the stored FIDO2 factor row is not a FIDO2 config".to_string(),
                    ));
                }
                None => Vec::new(),
            };
            let Some(outcome) = mutate(&mut credentials) else {
                return Ok(None);
            };
            let next = FactorConfig::Fido2(crate::authn::factor::Fido2Config { credentials });
            let swapped = match &prior {
                Some(prior @ FactorConfig::Fido2(_)) => {
                    self.inner
                        .factors
                        .compare_and_save_factor(user_scope, prior, next)
                        .await
                }
                _ => {
                    self.inner
                        .factors
                        .insert_factor_if_absent(user_scope, next)
                        .await
                }
            }
            .map_err(AuthnError::Store)?;
            if swapped {
                return Ok(Some(outcome));
            }
        }
        Err(AuthnError::ExternalService(
            "passkey list kept changing concurrently; retry".to_string(),
        ))
    }

    /// Record a successful authentication on the stored passkey it used.
    ///
    /// Returns `Ok(false)`, writing nothing, when the stored list no longer
    /// holds the credential that produced `auth_result` (the passkey was
    /// deleted after the ceremony began), when the user has no passkeys at
    /// all, or when the stored signature counter has reached the asserted
    /// one: another ceremony recorded it since this one began, and the
    /// authenticator that signed both is a copy.
    /// The caller must treat that as a failed assertion.
    async fn save_fido2_credentials(
        &self,
        user_scope: &AuthnScope,
        auth_result: &webauthn_rs::prelude::AuthenticationResult,
    ) -> Result<bool, AuthnError<I::Error>> {
        let now = self.inner.clock.now();
        let saved = self
            .update_fido2_credentials(user_scope, |credentials| {
                let used = credentials
                    .iter_mut()
                    .find(|c| c.cred_id() == auth_result.cred_id())?;
                if !used.key.admits_counter(auth_result) {
                    tracing::warn!(
                        "FIDO2 assertion refused: its signature counter is not past the stored one"
                    );
                    return None;
                }
                used.record_authentication(auth_result, now);
                Some(())
            })
            .await?;
        Ok(saved.is_some())
    }

    /// Store the ceremony-started timestamp for the ceremony that owns
    /// `state_key`. A ceremony that cannot be timed must not start: when the
    /// stamp does not fit the session this is [`AuthnError::NoFlow`].
    pub(super) async fn stamp_ceremony_start(
        &self,
        session: &AuthSession,
        state_key: &str,
    ) -> Result<(), AuthnError<I::Error>> {
        let stored = session
            .set_custom(
                fido2_keys::started_key(state_key),
                serde_json::Value::String(self.inner.clock.now().to_rfc3339_numeric_offset()),
            )
            .await;
        if stored {
            Ok(())
        } else {
            Err(AuthnError::NoFlow)
        }
    }

    /// Clear a ceremony's state key and its timestamp from the session.
    pub(super) async fn clear_ceremony_state(&self, session: &AuthSession, state_key: &str) {
        if !session.set_custom(state_key, serde_json::Value::Null).await {
            tracing::warn!(
                "the session refused the cleared passkey ceremony state; its custom data is \
                 past the cap, and the ceremony stays readable until it is within it"
            );
        }
        self.clear_ceremony_timestamp(session, state_key).await;
    }

    /// Retire a discoverable ceremony: its state, which holds the tenant it
    /// began for, and its stamp. Every way
    /// out of [`finish_discoverable_login`](RequestAuthnService::finish_discoverable_login)
    /// that does not take them goes through here.
    pub(super) async fn clear_discoverable_ceremony(&self, session: &AuthSession) {
        self.clear_ceremony_state(session, fido2_keys::DISC_STATE)
            .await;
    }

    /// Clear ONLY the ceremony timestamp; the state key has already been
    /// consumed via [`AuthSession::take_custom`]. Used by the hardened
    /// paths that take the ceremony state atomically with the read.
    pub(super) async fn clear_ceremony_timestamp(&self, session: &AuthSession, state_key: &str) {
        if !session
            .set_custom(fido2_keys::started_key(state_key), serde_json::Value::Null)
            .await
        {
            tracing::warn!(
                "the session refused the cleared passkey ceremony stamp; its custom data is \
                 past the cap, and the stamp stays until it is within it"
            );
        }
    }

    /// Check if the FIDO2 ceremony that owns `state_key` has exceeded the
    /// configured timeout.
    ///
    /// Fails closed: if the ceremony timestamp is missing or unparseable,
    /// the ceremony is considered expired. This prevents stale or corrupted
    /// sessions from bypassing timeout enforcement.
    pub(super) async fn is_ceremony_expired(&self, session: &AuthSession, state_key: &str) -> bool {
        let Some(started) = session.get_custom(fido2_keys::started_key(state_key)).await else {
            // No timestamp → ceremony was never properly started; fail closed.
            tracing::warn!("FIDO2 ceremony timestamp missing; treating as expired (fail closed)");
            return true;
        };
        let Some(ts) = started.as_str() else {
            tracing::warn!("FIDO2 ceremony timestamp not a string; treating as expired");
            return true;
        };
        let Ok(started_at) = axess_clock::Timestamp::parse_rfc3339(ts) else {
            tracing::warn!("FIDO2 ceremony timestamp unparseable; treating as expired");
            return true;
        };
        // Another instance, whose clock is a little ahead, may have begun it.
        let limit = self.inner.fido2_options.ceremony_timeout;
        !is_within(started_at, self.inner.clock.now(), limit)
    }

    /// Begin a passwordless/discoverable FIDO2 authentication.
    ///
    /// The challenge is sent as the provider issued it: with
    /// [`DefaultFido2Provider`](axess_factors::fido2::DefaultFido2Provider),
    /// conditional mediation, as `webauthn-rs` issues it.
    /// [`begin_discoverable_login_with`](Self::begin_discoverable_login_with)
    /// chooses the tenant and the prompt.
    ///
    /// The browser signs the challenge, and
    /// [`finish_discoverable_login`](RequestAuthnService::finish_discoverable_login)
    /// signs the user in:
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::authn::FactorOutcome;
    ///
    /// # use axess_core::authn::{
    /// #     AuditContext, AuthMethod, AuthnScope, AuthnService, EntityState, FactorConfig,
    /// #     FactorKind, FactorStore, IdentityAdmin, RequestAudit, User, UserId,
    /// # };
    /// # use axess_core::Clock;
    /// # use axess_factors::fido2::{DefaultFido2Provider, Fido2Config, Fido2Credential};
    /// # use axess_identity::testing::{tenant, user};
    /// # use webauthn_rs::prelude::{Url, WebauthnBuilder};
    /// # include!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/doc_passkey/mod.rs"));
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let clock = axess_core::MockClock::at_reference();
    /// # let store = axess_core::InMemoryBackend::new()
    /// #     .with_clock(clock.clone())
    /// #     .with_default_tenant("acme", "Acme Inc.");
    /// # let (tenant_id, user_id) = (tenant("acme"), user("alice"));
    /// # let (id, of, active) = (user_id.to_string(), tenant_id.to_string(), EntityState::Active);
    /// # let mut alice = User::new(id, of, "alice", "Alice", active, UserId::system(), clock.now())?;
    /// # let passkey = ExamplePasskey::new(uuid::Uuid::from_u128(1))?;
    /// # alice.webauthn_id = Some(passkey.handle);
    /// # store.create_user(alice.clone()).await?;
    /// # let scope = AuthnScope::User { tenant_id, user_id };
    /// # let credential = Fido2Credential::new(passkey.stored()?, "laptop", clock.now());
    /// # let config = Fido2Config { credentials: vec![credential] };
    /// # store.save_factor(&scope, FactorConfig::Fido2(config)).await?;
    /// # let method = AuthMethod::sequential("passkey-only", vec![FactorKind::Fido2], scope.clone());
    /// # store.save_method(&scope, method).await?;
    /// # let origin = Url::parse("https://example.com")?;
    /// # let webauthn = WebauthnBuilder::new("example.com", &origin)?.build()?;
    /// # let authn = AuthnService::builder_from_backend(store)
    /// #     .with_clock(clock)
    /// #     .with_fido2(DefaultFido2Provider::new(webauthn))
    /// #     .build()
    /// #     .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let session = axess_core::testing::test_session();
    /// let challenge = authn.begin_discoverable_login(&session).await?;
    /// // The page passes `challenge` to `navigator.credentials.get()` and posts
    /// // the assertion back.
    /// # let assertion = passkey.sign(&challenge)?;
    ///
    /// // The user handle in it is `User::webauthn_id`: look the user up by it.
    /// let handle = assertion.get_user_unique_id().ok_or("no user handle")?;
    /// # assert_eq!(handle, passkey.handle.as_bytes());
    /// # let user = alice;
    /// let credentials = authn.list_fido2_credentials(&user).await?;
    /// let outcome = authn
    ///     .finish_discoverable_login(&assertion, &user, &credentials, &session)
    ///     .await?;
    /// assert!(matches!(outcome, FactorOutcome::Authenticated));
    /// assert!(session.is_authenticated().await);
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(skip(self, session))]
    pub async fn begin_discoverable_login(
        &self,
        session: &AuthSession,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        self.begin_discoverable(session, None, None).await
    }

    /// Begin a passwordless/discoverable FIDO2 authentication that may only
    /// finish for a user of `tenant_id`.
    ///
    /// Same as [`begin_discoverable_login`](Self::begin_discoverable_login),
    /// and the tenant is remembered with the ceremony:
    /// [`finish_discoverable_login`](RequestAuthnService::finish_discoverable_login)
    /// refuses a user of any other tenant with [`AuthnError::CrossTenant`].
    /// Use it on any login page that belongs to one tenant, since a
    /// discoverable credential names a user and says nothing of tenants.
    #[tracing::instrument(skip(self, session))]
    pub async fn begin_discoverable_login_in_tenant(
        &self,
        tenant_id: &TenantId,
        session: &AuthSession,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        self.begin_discoverable(session, Some(*tenant_id), None)
            .await
    }

    /// Begin a passwordless/discoverable FIDO2 authentication as `login`
    /// describes it: bound to a tenant or to none, and presented by the
    /// browser as [`DiscoverableLogin::prompt`] says.
    ///
    /// The prompt is where cross-device authentication is asked for
    /// ([`DiscoverablePrompt::CrossDevice`](crate::authn::factor::DiscoverablePrompt::CrossDevice)):
    /// the browser shows a QR code and the passkey on the phone that scans
    /// it signs the challenge. That exchange runs between the browser and
    /// the phone, so the ceremony state stored here, its timeout and
    /// [`finish_discoverable_login`](RequestAuthnService::finish_discoverable_login)
    /// are the same for every prompt.
    ///
    /// Returns the challenge for the browser. A ceremony whose state, start
    /// time or tenant does not fit the session is [`AuthnError::NoFlow`],
    /// as is a service with no FIDO2 provider.
    ///
    /// A begin retires the passwordless ceremony the session held before
    /// it, whether or not it succeeds: the earlier challenge can no longer
    /// be finished, and a begin that fails leaves no ceremony at all.
    #[tracing::instrument(skip(self, session))]
    pub async fn begin_discoverable_login_with(
        &self,
        session: &AuthSession,
        login: DiscoverableLogin,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        self.begin_discoverable(session, login.tenant, Some(login.prompt))
            .await
    }

    /// The body of the three begins: the ceremony bound to `tenant` when
    /// there is one, and its challenge rewritten for `prompt` when the caller
    /// chose one; with none it goes out as the provider issued it.
    async fn begin_discoverable(
        &self,
        session: &AuthSession,
        tenant: Option<TenantId>,
        prompt: Option<crate::authn::factor::DiscoverablePrompt>,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        session.require_checked().await?;
        // An earlier ceremony ends here, whole: its state, its start time
        // and its tenant. Whatever becomes of this begin, the challenge the
        // browser already holds cannot be finished, with its tenant or
        // without it.
        self.clear_discoverable_ceremony(session).await;
        // Data stored under a higher cap leaves no room at any try.
        session.clear_custom_past_cap().await;
        let begun = self.store_discoverable(session, tenant, prompt).await;
        if begun.is_err() {
            // A begin that fails part way leaves no half of a ceremony.
            self.clear_discoverable_ceremony(session).await;
        }
        begun
    }

    /// Start the ceremony and store all of it: its state with its tenant,
    /// and its start time.
    async fn store_discoverable(
        &self,
        session: &AuthSession,
        tenant: Option<TenantId>,
        prompt: Option<crate::authn::factor::DiscoverablePrompt>,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        let fido2 = self.fido2_provider("begin a passkey login");
        let webauthn = match &fido2 {
            Some(w) => w,
            None => return Err(AuthnError::NoFlow),
        };
        let (mut challenge, auth_state) =
            webauthn.start_discoverable_authentication().map_err(|e| {
                tracing::warn!("FIDO2 start_discoverable_authentication failed: {e:?}");
                AuthnError::NoFlow
            })?;
        // The prompt is the browser's to read; the state holds none of it.
        if let Some(prompt) = prompt {
            prompt.apply(&mut challenge);
        }

        let state_json = serde_json::to_value(DiscoverableInFlight {
            tenant,
            state: auth_state,
        })
        .map_err(|_| AuthnError::NoFlow)?;
        if !session.set_custom(fido2_keys::DISC_STATE, state_json).await {
            // The ceremony state did not fit; a challenge handed out without
            // it could never be finished.
            return Err(AuthnError::NoFlow);
        }
        self.stamp_ceremony_start(session, fido2_keys::DISC_STATE)
            .await?;

        serde_json::to_value(&challenge).map_err(|_| AuthnError::NoFlow)
    }

    // ── Credential management ────────────────────────────────────────────────

    /// List all FIDO2 credentials registered for a user.
    #[tracing::instrument(skip(self, user))]
    pub async fn list_fido2_credentials(
        &self,
        user: &crate::authn::types::User,
    ) -> Result<Vec<crate::authn::factor::Fido2Credential>, AuthnError<I::Error>> {
        let user_scope = AuthnScope::User {
            tenant_id: user.tenant_id,
            user_id: user.id,
        };
        match self
            .inner
            .factors
            .load_factor(&user_scope, FactorKind::Fido2)
            .await
        {
            Ok(Some(FactorConfig::Fido2(cfg))) => Ok(cfg.credentials),
            Ok(_) => Ok(vec![]),
            Err(e) => Err(AuthnError::Store(e)),
        }
    }
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Take the challenge of the login of `user_id` out of the session: `None`
    /// when there is none, it has expired, does not read or was issued in
    /// another login. Its timestamp stays for the caller to clear.
    ///
    /// The state is taken atomically (read + remove under one
    /// write lock) so two parallel POSTs of the same valid assertion
    /// cannot both observe and consume the same ceremony state. If the
    /// authenticator returns a sign-counter of 0 (common on platform
    /// authenticators), webauthn-rs's replay check is a no-op and this
    /// is the only thing standing between an attacker with a captured
    /// assertion and a successful re-use.
    async fn take_step_challenge(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        session: &AuthSession,
    ) -> Option<axess_factors::fido2::Fido2Authentication> {
        let state_json = session.take_custom(fido2_keys::AUTH_STATE).await?;
        if self
            .is_ceremony_expired(session, fido2_keys::AUTH_STATE)
            .await
        {
            return None;
        }
        // The state names the ceremony that began it and whose login it was
        // issued in; state an earlier release wrote does not read, and the
        // user begins again.
        let StepInFlight {
            user,
            tenant,
            state,
        } = serde_json::from_value(state_json).ok()?;
        // Taking it read the stored row again, so the session's login is
        // compared as it is now, not as it was when the verification began.
        let (now_user, now_tenant, _) = session.authenticating_state().await?;
        let issued_to = (user, tenant);
        if issued_to != (*user_id, *tenant_id) || issued_to != (now_user, now_tenant) {
            tracing::warn!(
                user_id = %user_id,
                "FIDO2 assertion refused: its challenge was issued in another login"
            );
            return None;
        }
        Some(state)
    }

    /// Verify a FIDO2/WebAuthn authentication assertion.
    pub(super) async fn verify_fido2_factor(
        &self,
        credential: &FactorCredential,
        config: &FactorConfig,
        user_scope: &AuthnScope,
        user_id: &UserId,
        tenant_id: &TenantId,
        session: &AuthSession,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        let fido2 = self.fido2_provider("verify a FIDO2 factor");
        let webauthn = match &fido2 {
            Some(w) => w,
            None => return Ok(FactorOutcome::InvalidCredential),
        };

        let FactorConfig::Fido2(stored) = config else {
            return Ok(FactorOutcome::InvalidCredential);
        };

        let assertion = match credential.as_public_key_credential() {
            Some(a) => a,
            None => return Ok(FactorOutcome::InvalidCredential),
        };

        let Some(auth_state) = self.take_step_challenge(user_id, tenant_id, session).await else {
            self.clear_ceremony_timestamp(session, fido2_keys::AUTH_STATE)
                .await;
            return Ok(FactorOutcome::InvalidCredential);
        };

        let auth_result = match webauthn.finish_authentication(&assertion, &auth_state) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(ceremony = %auth_state.ceremony(), "FIDO2 assertion refused: {e:?}");
                self.clear_ceremony_timestamp(session, fido2_keys::AUTH_STATE)
                    .await;
                // Route through the canonical failure helper so FIDO2
                // matches the canonical audit ordering and store-error muting.
                return self
                    .record_factor_failure(user_id, tenant_id, &FactorKind::Fido2, session)
                    .await;
            }
        };

        // Clear the ceremony timestamp FIRST. The state blob has
        // already been atomically consumed by `take_custom` above, so the
        // ceremony is fully retired in the session by the time we attempt
        // the credential save. If `save_fido2_credentials` then errors,
        // the session is in a clean state; the user can begin a fresh
        // ceremony immediately rather than tripping the
        // `is_ceremony_expired` fast-path on a stale timestamp.
        self.clear_ceremony_timestamp(session, fido2_keys::AUTH_STATE)
            .await;

        // A passkey deleted after the ceremony began is no longer a
        // credential of this user: the assertion verified against a stale
        // list, so it counts as a failed attempt and authenticates nothing.
        if !self
            .save_fido2_credentials(user_scope, &auth_result)
            .await?
        {
            return self
                .record_factor_failure(user_id, tenant_id, &FactorKind::Fido2, session)
                .await;
        }

        // What the assertion proved. A trust anchor only from an attested
        // ceremony, and only when the credential's attestation still
        // verifies against the anchor the provider holds now.
        let trust_anchor = match &auth_state {
            axess_factors::fido2::Fido2Authentication::AttestedPasskey { .. } => stored
                .credentials
                .iter()
                .find(|c| c.cred_id() == auth_result.cred_id())
                .and_then(|c| webauthn.attests(&c.key))
                .map(std::sync::Arc::from),
            _ => None,
        };
        let proof = crate::authn::assurance::FactorAssurance::from_fido2_result(
            &auth_result,
            trust_anchor,
            self.inner.clock.now(),
        );
        session
            .advance_factor(proof, &self.inner.preserved_custom_keys)
            .await;

        let outcome = self
            .complete_factor_step(user_id, tenant_id, session)
            .await?;

        // Device-binding hook: when the `device` subsystem is wired in
        // via a custom `Fido2Provider`, this updates
        // `DeviceBinding::WebAuthn.last_used_at` and (if the credential
        // is not yet bound to this device) creates the binding row. It
        // fires on every FIDO2 ceremony that SUCCEEDED, including this
        // standard MFA path, so a stolen credential authenticating from a
        // fresh device produces a `DeviceBinding::WebAuthn` row tying that
        // credential to a new `DeviceId`. It runs after the step completes:
        // `complete_factor_step` can still refuse (the account was
        // suspended meanwhile, the registry would not take the session),
        // and a binding row must not record a login that did not happen.
        credential_used(webauthn, auth_result.cred_id(), session).await;
        Ok(outcome)
    }
}

/// Hand the provider's device-binding hook the device this request proved
/// (`ReadOnlySession::proven_device`), by its token or its key, and skip the
/// call when it proved none. The session's device alone is a label: a
/// request with the session cookie and no proof of the device keeps it,
/// so a ceremony performed on another browser with a copied cookie would
/// otherwise be recorded against the session's own device.
async fn credential_used(
    provider: &std::sync::Arc<dyn axess_factors::fido2::Fido2Provider>,
    credential: &webauthn_rs::prelude::CredentialID,
    session: &AuthSession,
) {
    #[cfg(feature = "device")]
    if let Some(device) = session.proven_device().await {
        provider.on_credential_used(credential, &device.id());
    }
    // Without the device subsystem no request proves a device.
    #[cfg(not(feature = "device"))]
    let _ = (provider, credential, session);
}
