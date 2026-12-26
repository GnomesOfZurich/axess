//! The stamp that bounds a half-finished login.
//!
//! `begin_login` records when the flow began and an epoch of the credentials
//! it began against. Every later step checks both: a flow older than the
//! service's flow TTL, or begun against a password or method that has since
//! changed, is dropped and answers `NoFlow`. Without this an attacker holding
//! a session at the second factor outlived a password reset, and a flow begun
//! before a factor was enrolled finished without it.
//!
//! The stamp lives in the session's custom data, under [`FLOW_KEY`], which
//! only server code writes; a session without one (a flow begun by an
//! earlier release) is treated as stale, and a flow whose stamp does not fit
//! in the session is not begun.
//!
//! The request that verified the last factor claims the session before it
//! registers it ([`RequestAuthnService::claim_flow`](crate::authn::service::RequestAuthnService)),
//! so that of a form posted twice one post signs in.
//!
//! The password enters the epoch by its identity (see [`password_identity`]),
//! which a rehash of the same password keeps, so a rehash is no change of
//! credential and needs no special case.

use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthFailureReason},
    factor::{FactorConfig, FactorKind, FactorStep, PasswordConfig},
    ids::{TenantId, UserId},
    store::{FactorStore, IdentityStore},
    types::AuthnScope,
};
use crate::session::age::is_within;
use crate::session::extractor::AuthSession;
use crate::session::layer::handle::Claimed;
use axess_clock::Timestamp;
use serde::{Deserialize, Serialize};

/// Session custom key holding the [`FlowStamp`].
pub(crate) const FLOW_KEY: &str = crate::session::data::LOGIN_FLOW_KEY;

/// What the log says of a flow that is not begun for want of room.
pub(super) const STAMP_DOES_NOT_FIT: &str = "the record of a login or a step-up does not fit in \
     the session beside its custom data; the flow is not begun";

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct FlowStamp {
    started_at: Timestamp,
    method: String,
    epoch: String,
    /// The steps the epoch was computed over, for a flow whose steps are
    /// not those of a stored method (a step-up); `None` reads the method's
    /// steps from the store at every check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    steps: Option<Vec<FactorStep>>,
}

/// The identity of a stored password: its `password_id`, or for a config
/// without one (a new password, or one stored before the field existed) a
/// digest of its hash. A rehash writes this value into the new config's
/// `password_id`, so the identity survives a rehash and changes with a new
/// password. An absent password is the identity of the empty hash.
pub(crate) fn password_identity(cfg: Option<&PasswordConfig>) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let digest = |hash: &str| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(hash))
    };
    match cfg {
        Some(PasswordConfig {
            password_id: Some(id),
            ..
        }) => id.clone(),
        Some(cfg) => digest(cfg.hash.as_ref()),
        None => digest(""),
    }
}

/// The canonical form of a method's steps that the epoch digests.
fn serialise_steps<E: std::error::Error + Send + Sync + 'static>(
    steps: &[FactorStep],
) -> Result<String, AuthnError<E>> {
    serde_json::to_string(steps)
        .map_err(|e| AuthnError::Internal(format!("factor steps cannot be serialised: {e}")))
}

/// The epoch digest over the password identity, the method and its steps.
fn epoch_digest(password: &str, method: &str, steps: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    for part in [password, method, steps] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hasher.finalize())
}

impl<I, F> crate::authn::service::RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The identity of the user's password as stored now.
    async fn stored_password_identity(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
    ) -> Result<String, AuthnError<I::Error>> {
        let scope = AuthnScope::User {
            tenant_id: *tenant_id,
            user_id: *user_id,
        };
        let config = self
            .inner
            .factors
            .resolve_factor(&scope, FactorKind::Password)
            .await
            .map_err(AuthnError::Store)?
            .map(|r| r.config);
        Ok(match &config {
            Some(FactorConfig::Password(cfg)) => password_identity(Some(cfg)),
            _ => password_identity(None),
        })
    }

    /// The steps of the user's method `method` as stored now, in the form
    /// the epoch digests, or a marker for a method that is gone.
    async fn stored_method_steps(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        method: &str,
    ) -> Result<String, AuthnError<I::Error>> {
        let found = self
            .inner
            .factors
            .available_methods(user_id, tenant_id)
            .await
            .map_err(AuthnError::Store)?
            .into_iter()
            .find(|m| &*m.name == method);
        match found {
            Some(m) => serialise_steps(&m.steps),
            None => Ok("<method gone>".to_owned()),
        }
    }

    /// A digest of what a login of `method` for this user depends on: the
    /// stored password's identity and the method's steps. Replacing the
    /// password (reset, admin set), enrolling or removing a factor, or
    /// changing the method's policy changes it; using a factor or rehashing
    /// the password does not.
    pub(crate) async fn credential_epoch(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        method: &str,
    ) -> Result<String, AuthnError<I::Error>> {
        let password = self.stored_password_identity(user_id, tenant_id).await?;
        let steps = self.stored_method_steps(user_id, tenant_id, method).await?;
        Ok(epoch_digest(&password, method, &steps))
    }

    /// The stamp of a flow whose steps are given rather than read from a
    /// stored method (a step-up): its epoch covers the stored password's
    /// identity and `steps`, and the stamp carries `steps` so every later check
    /// computes the same epoch. Returns the stamp as the session value to
    /// write under [`FLOW_KEY`].
    pub(crate) async fn stamp_for_steps(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        method: &str,
        steps: &[FactorStep],
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        let serialised = serialise_steps(steps)?;
        let password = self.stored_password_identity(user_id, tenant_id).await?;
        let stamp = FlowStamp {
            started_at: self.inner.clock.now(),
            epoch: epoch_digest(&password, method, &serialised),
            method: method.to_owned(),
            steps: Some(steps.to_vec()),
        };
        serde_json::to_value(&stamp)
            .map_err(|e| AuthnError::Internal(format!("flow stamp cannot be serialised: {e}")))
    }

    /// Whether `stamp` is current: its epoch is the one the credentials give
    /// now. A stamp carrying its own steps is judged on those; any other on
    /// the stored method's.
    async fn stamp_is_current(
        &self,
        user_id: &UserId,
        tenant_id: &TenantId,
        stamp: &FlowStamp,
    ) -> Result<bool, AuthnError<I::Error>> {
        let password = self.stored_password_identity(user_id, tenant_id).await?;
        let steps = match &stamp.steps {
            Some(steps) => serialise_steps(steps)?,
            None => {
                self.stored_method_steps(user_id, tenant_id, &stamp.method)
                    .await?
            }
        };
        Ok(epoch_digest(&password, &stamp.method, &steps) == stamp.epoch)
    }

    /// Refuse a login when `session` has no room for the longest stamp one may
    /// take, as [`refuse_full_session`](Self::refuse_full_session) does.
    /// Asked before anybody is looked up: refused only for the identifiers
    /// that exist, a visitor who fills their own session would learn which
    /// those are. A session with no custom data has filled nothing and is not
    /// measured. Data stored under a higher cap is cleared first, as every
    /// write clears it.
    pub(crate) async fn require_room_for_flow(
        &self,
        session: &AuthSession,
        refused: AuthEventBuilder,
    ) -> Result<(), AuthnError<I::Error>> {
        session.clear_custom_past_cap().await;
        if !session.has_custom().await {
            return Ok(());
        }
        let longest = "m".repeat(crate::validation::MAX_IDENTIFIER_BYTES);
        let value = self.stamp_value(&longest, epoch_digest("", "", ""))?;
        if session.has_room_for(FLOW_KEY, &value).await {
            return Ok(());
        }
        Err(self.refuse_full_session(session, refused).await)
    }

    /// The stamp of the flow about to begin, for the caller to put in the
    /// session as the flow begins. Called with the epoch computed before the
    /// session moved, so a store error leaves the session untouched.
    ///
    /// A session without room for it is refused, `refused` being the row that
    /// says so: the caller begins nothing then, as no later step of a flow
    /// without a stamp is let through.
    pub(crate) async fn flow_stamp(
        &self,
        session: &AuthSession,
        method: &str,
        epoch: String,
        refused: AuthEventBuilder,
    ) -> Result<NewStamp, AuthnError<I::Error>> {
        let value = self.stamp_value(method, epoch)?;
        if session.has_room_for(FLOW_KEY, &value).await {
            // A login begun on a session somebody is signed in on takes its
            // place.
            self.name_registry(session).await;
            return Ok(NewStamp(value));
        }
        Err(self.refuse_full_session(session, refused).await)
    }

    /// The stamp of a flow of `method` that begins now, as the session value.
    fn stamp_value(
        &self,
        method: &str,
        epoch: String,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        let stamp = FlowStamp {
            started_at: self.inner.clock.now(),
            method: method.to_owned(),
            epoch,
            steps: None,
        };
        serde_json::to_value(&stamp)
            .map_err(|e| AuthnError::Internal(format!("flow stamp cannot be serialised: {e}")))
    }

    /// The refusal of a login whose stamp does not fit in `session`:
    /// [`AuthnError::NoFlow`], or the audit error when the row `refused`
    /// cannot be written. A session nobody is signed in on is cleared, since
    /// it would refuse every later attempt too.
    async fn refuse_full_session(
        &self,
        session: &AuthSession,
        refused: AuthEventBuilder,
    ) -> AuthnError<I::Error> {
        tracing::warn!("{STAMP_DOES_NOT_FIT}");
        self.inner.metrics.auth_flow.auth_failure();
        let row = refused.with_error(AuthFailureReason::from("session_full"));
        if let Err(unwritten) = self.emit_audit(row).await {
            return unwritten;
        }
        if !session.is_authenticated().await {
            self.leave_guest(session).await;
        }
        AuthnError::NoFlow
    }

    async fn read_flow_stamp(&self, session: &AuthSession) -> Option<FlowStamp> {
        let value = session.get_custom(FLOW_KEY).await?;
        serde_json::from_value(value).ok()
    }

    /// Require the flow in progress to be fresh and current.
    ///
    /// Returns `Ok(())` when the flow began within the flow TTL against the
    /// credentials as they are now. Otherwise the session is cleared (back
    /// to anonymous) and the answer is [`AuthnError::NoFlow`]; so it is when the
    /// session has no stamp. A session whose login another request is finishing
    /// is left to that request.
    pub(crate) async fn require_current_flow(
        &self,
        session: &AuthSession,
        user_id: &UserId,
        tenant_id: &TenantId,
    ) -> Result<(), AuthnError<I::Error>> {
        let now = self.inner.clock.now();
        if session.login_claimed_by_another(now).await {
            session.let_go().await;
            return Err(AuthnError::NoFlow);
        }
        // Before anything the caller can give up: the finish ends the entry of
        // a session whose step-up comes to nothing.
        self.name_registry(session).await;
        let Some(stamp) = self.read_flow_stamp(session).await else {
            tracing::info!(user_id = %user_id, "a login without its stamp; dropping it");
            self.leave_guest(session).await;
            return Err(AuthnError::NoFlow);
        };
        // Another instance, whose clock is a little ahead, may have begun it.
        if !is_within(stamp.started_at, now, self.inner.flow_ttl) {
            tracing::info!(user_id = %user_id, "login flow expired; dropping it");
            self.leave_guest(session).await;
            return Err(AuthnError::NoFlow);
        }
        if !self.stamp_is_current(user_id, tenant_id, &stamp).await? {
            tracing::info!(
                user_id = %user_id,
                "credentials changed since the login began; dropping the flow"
            );
            self.leave_guest(session).await;
            return Err(AuthnError::NoFlow);
        }
        Ok(())
    }

    /// Claim the login and take its stamp, so that of any number of requests
    /// that verified the last factor of one login exactly one goes on to
    /// register the session. The others are refused before they touched
    /// anything the login holds, and leave the session to it.
    ///
    /// The stamp stays on the stored row, and is not in the session this
    /// request leaves: when the request comes to nothing, the login can be
    /// finished again within the flow TTL once the claim has lapsed.
    pub(crate) async fn claim_flow(
        &self,
        session: &AuthSession,
        user_id: &UserId,
    ) -> Result<TakenStamp, AuthnError<I::Error>> {
        self.claim_login(session, user_id).await?;
        let stamp = self.read_flow_stamp(session).await;
        session.remove_custom(FLOW_KEY).await;
        Ok(TakenStamp(stamp))
    }

    /// Claim the session for the login this request finishes on it, before
    /// anything is registered. A session that another request holds, or that
    /// is gone, is left alone.
    ///
    /// # Errors
    ///
    /// [`AuthnError::NoFlow`] when the session is not this request's to sign in
    /// on, and [`AuthnError::ExternalService`] when the session store does not
    /// answer: the session is left alone then too, and the login can be
    /// finished again.
    pub(crate) async fn claim_login(
        &self,
        session: &AuthSession,
        user_id: &UserId,
    ) -> Result<(), AuthnError<I::Error>> {
        let refused = match session.claim_login(self.inner.clock.now()).await {
            Claimed::Held => return Ok(()),
            Claimed::Refused => AuthnError::NoFlow,
            Claimed::Unanswered => {
                AuthnError::ExternalService("session store: the login was not claimed".into())
            }
        };
        tracing::warn!(
            user_id = %user_id,
            "another request of the session finishes a login on it, or the store did not answer; \
             refusing this one"
        );
        session.let_go().await;
        Err(refused)
    }

    /// Whether the credentials are still those the flow of `stamp` began
    /// against. Asked once the session is registered.
    pub(crate) async fn flow_still_current(
        &self,
        stamp: &TakenStamp,
        user_id: &UserId,
        tenant_id: &TenantId,
    ) -> Result<bool, AuthnError<I::Error>> {
        match &stamp.0 {
            Some(stamp) => self.stamp_is_current(user_id, tenant_id, stamp).await,
            None => Ok(false),
        }
    }
}

/// The stamp of a login that begins, which its session has room for.
pub(crate) struct NewStamp(serde_json::Value);

impl NewStamp {
    /// Write the stamp; `false` when the session has filled up meanwhile, and
    /// the flow is not to begin.
    pub(crate) async fn put_in(self, session: &AuthSession) -> bool {
        session.set_custom(FLOW_KEY, self.0).await
    }
}

/// The stamp of a login this request finishes; `None` when there is none, or it
/// does not read: neither is current.
pub(crate) struct TakenStamp(Option<FlowStamp>);

#[cfg(test)]
mod stamp_tests {
    use super::*;
    use crate::authn::factor::{PasswordRules, ZeroizedString};

    fn config(hash: &str, password_id: Option<&str>) -> PasswordConfig {
        PasswordConfig {
            hash: ZeroizedString::new(hash),
            rules: PasswordRules::default(),
            password_id: password_id.map(str::to_owned),
        }
    }

    /// A rehash writes the identity of the config it replaces, so the
    /// identity survives the new hash; a new password (no carried id) is a
    /// new identity.
    #[test]
    fn a_rehash_keeps_the_identity_and_a_new_password_does_not() {
        let stored = config("$argon2id$old", None);
        let carried = password_identity(Some(&stored));
        let rehashed = config("$argon2id$new-params", Some(&carried));
        assert_eq!(password_identity(Some(&rehashed)), carried);
        let again = config("$argon2id$newer-params", Some(&carried));
        assert_eq!(password_identity(Some(&again)), carried);
        let changed = config("$argon2id$other-password", None);
        assert_ne!(password_identity(Some(&changed)), carried);
        assert_ne!(password_identity(None), carried);
    }

    /// The stamp's start is stored as an RFC 3339 instant in UTC with the
    /// fewest fraction digits that hold it, and a stored stamp reads back.
    #[test]
    fn a_stamp_keeps_the_text_of_its_start() {
        let stored = r#"{"started_at":"2026-01-01T00:00:00.120Z","method":"password","epoch":"e"}"#;
        let stamp: FlowStamp = serde_json::from_str(stored).expect("reads");
        assert_eq!(serde_json::to_string(&stamp).expect("writes"), stored);
    }

    /// A step-up stamp carries its steps as a list in the stamp itself, not
    /// as a JSON string inside it.
    #[test]
    fn a_step_up_stamp_carries_its_steps_as_a_list() {
        let stamp = FlowStamp {
            started_at: Timestamp::UNIX_EPOCH,
            method: "step-up".into(),
            epoch: "e".into(),
            steps: Some(vec![FactorStep::Required(FactorKind::Totp)]),
        };
        let value = serde_json::to_value(&stamp).unwrap();
        assert!(value["steps"].is_array(), "{value}");
        let back: FlowStamp = serde_json::from_value(value).unwrap();
        assert_eq!(back.steps, stamp.steps);
    }
}
