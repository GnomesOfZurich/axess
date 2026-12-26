//! Step-up: ask an already authenticated session for another factor.
//!
//! [`begin_step_up`](crate::authn::service::RequestAuthnService::begin_step_up)
//! moves an `Authenticated` session back into `Authenticating` with the
//! requested factors as its remaining step. The ordinary
//! `prepare_factor` and `verify_factor` calls then drive it, and finishing
//! the step yields an `Authenticated` session again, with a fresh
//! authentication time and every factor completed so far.

use crate::authn::{
    error::AuthnError,
    factor::{FactorKind, FactorStep},
    store::{FactorStore, IdentityStore},
    types::AuthnScope,
};
use crate::session::age::is_within;
use crate::session::data::{AuthFlow, AuthState, STEP_UP_LABEL};
use crate::session::extractor::{AuthSession, ReadOnlySession};
use axess_clock::Timestamp;

impl ReadOnlySession {
    /// Whether the session is authenticated and its authentication (or last
    /// step-up) was no more than `max_age` before `now`.
    ///
    /// Pass the service's clock reading as `now`. A `false` is the cue to
    /// call `begin_step_up`.
    ///
    /// The age is that of the session's `authn_time`, the moment the most
    /// recent factor completed. After a step-up it is the step-up's, so it
    /// says nothing about how long ago an earlier factor (the password of
    /// the original login) was verified, nor about the session's own age,
    /// which counts from its login (`signed_in_at`).
    ///
    /// A time up to a minute after `now` is recent: the clocks of the
    /// instances that serve one session differ by a little. One further ahead
    /// has no age to judge and is not.
    pub async fn authenticated_within(&self, max_age: std::time::Duration, now: Timestamp) -> bool {
        let Some(snapshot) = self.snapshot().await else {
            return false;
        };
        is_within(snapshot.authn_time, now, max_age)
    }

    /// Whether the session is authenticated and `kind` was verified no more
    /// than `max_age` before `now`: the factor's own time, not the session's
    /// `authn_time`. After a step-up with TOTP, the password of the original
    /// login is as old as that login. A `false` is the cue to call
    /// `begin_step_up` with `kind`. A time after `now` is read as
    /// [`authenticated_within`](Self::authenticated_within) reads it.
    pub async fn completed_factor_within(
        &self,
        kind: &FactorKind,
        max_age: std::time::Duration,
        now: Timestamp,
    ) -> bool {
        self.auth_state()
            .await
            .factor_completed_at(kind)
            .is_some_and(|at| is_within(at, now, max_age))
    }

    /// Whether a step-up is open: `begin_step_up` moved an authenticated
    /// session to `Authenticating` and its factor is not yet verified.
    /// `false` for a login in progress, which is also `Authenticating`.
    ///
    /// A route that finishes a step-up reads this first, so that it never
    /// verifies a factor for a login someone else's route began: the two
    /// flows take the same `verify_factor`, and a login's first step may
    /// accept a factor (a password) the step-up route would then be a second
    /// door for.
    ///
    /// The answer is the state's own [`AuthFlow`], set when the step was
    /// opened; no method name decides it.
    pub async fn step_up_pending(&self) -> bool {
        matches!(
            self.auth_state().await,
            AuthState::Authenticating {
                flow: AuthFlow::StepUp { .. },
                ..
            }
        )
    }

    /// Whether the session is authenticated and `kind` is among the factors
    /// it has completed.
    ///
    /// A factor from the original login still counts after a step-up,
    /// however long ago it was verified. For freshness of one factor use
    /// [`completed_factor_within`](Self::completed_factor_within); for that of
    /// the most recent factor, [`authenticated_within`](Self::authenticated_within).
    pub async fn has_completed_factor(&self, kind: &FactorKind) -> bool {
        matches!(
            self.auth_state().await,
            AuthState::Authenticated { factors_completed, .. }
                if factors_completed.iter().any(|(k, _)| k == kind)
        )
    }
}

impl<I, F> crate::authn::service::RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Ask an authenticated session for another factor before a sensitive
    /// action.
    ///
    /// `factors` are alternatives: the user completes any one of them. Only
    /// the factors the user has enrolled are asked for (a factor nobody can
    /// satisfy would leave the session unable to finish); when none of them
    /// is enrolled the call is [`AuthnError::NoFlow`] and the session is
    /// left as it was. The session must be `Authenticated`; any other state
    /// is `NoFlow`, as is an empty `factors`, and a session whose custom data
    /// leaves no room for the record of the step-up. It becomes `Authenticating`
    /// with that single step remaining and every factor completed so far
    /// remembered, and the step is stamped like a login: a password
    /// replaced while it is open drops it. Drive it with
    /// [`prepare_factor`](Self::prepare_factor) and
    /// [`verify_factor`](Self::verify_factor): a wrong code is an ordinary
    /// failure (counted, audited, lockout applies), and the right one
    /// returns [`FactorOutcome::Authenticated`](crate::authn::service::FactorOutcome::Authenticated)
    /// with `factors_completed` holding the earlier factors and the new one,
    /// a later authentication time (`authn_time`), the login's time
    /// unchanged (`signed_in_at`, so the session's absolute age cap is not
    /// renewed), and a rotated session id. The answer
    /// is the first enrolled factor of `factors`, the one to prompt for.
    ///
    /// Until the step is finished the session is not authenticated, so an
    /// abandoned step-up ends the session's access: the caller shows the
    /// prompt on a dedicated page rather than inline.
    ///
    /// Gate the sensitive action with
    /// [`authenticated_within`](ReadOnlySession::authenticated_within) or
    /// [`has_completed_factor`](ReadOnlySession::has_completed_factor) and call
    /// this when it says no.
    ///
    /// A FIDO2 factor runs
    #[cfg_attr(
        feature = "fido2",
        doc = "[`Fido2Options::login_ceremony`](crate::authn::factor::Fido2Options::login_ceremony);"
    )]
    #[cfg_attr(not(feature = "fido2"), doc = "`Fido2Options::login_ceremony`;")]
    /// [`begin_step_up_for`](Self::begin_step_up_for) names the ceremony.
    ///
    /// # Example
    ///
    /// Alice signed in with her password, and has a TOTP factor:
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::authn::{
    ///     AuthMethod, AuthnScope, AuthnService, FactorConfig, FactorCredential, FactorKind,
    ///     FactorOutcome, FactorStore, TotpConfig, ZeroizedString,
    /// };
    /// # use axess_core::authn::{AuditContext, RequestAudit};
    /// # use axess_core::testing::{
    /// #     MockClock, MockFactorStore, MockIdentityStore, fixtures::password_config, tenant_record_at,
    /// #     test_session, user_record_at,
    /// # };
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (clock, start) = (MockClock::at_reference(), MockClock::reference_time());
    /// # let alice = user_record_at("alice", "acme", start);
    /// # let identity = MockIdentityStore::new()
    /// #     .with_clock(clock.clone())
    /// #     .with_tenant(tenant_record_at("acme", start))
    /// #     .with_user(alice.clone());
    /// # let scope = AuthnScope::User { tenant_id: alice.tenant_id, user_id: alice.id };
    /// # let factors = MockFactorStore::new();
    /// # let audit = RequestAudit::for_test(AuditContext::default());
    /// # let session = test_session();
    /// # factors.save_factor(&scope, password_config("Sample2+Sample")).await?;
    /// # let method = AuthMethod::sequential("password", vec![FactorKind::Password], scope.clone());
    /// # factors.save_method(&scope, method).await?;
    /// # let secret = ZeroizedString::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").into();
    /// # let totp = TotpConfig { secret, ..TotpConfig::default() };
    /// # factors.save_factor(&scope, FactorConfig::Totp(totp)).await?;
    /// # let service = AuthnService::builder(identity, factors)
    /// #     .with_clock(clock)
    /// #     .allow_plaintext_factor_secrets()
    /// #     .build()
    /// #     .with_audit_context(audit);
    /// service.login_with_password("alice", "acme", "Sample2+Sample", &session).await?;
    /// assert!(!session.has_completed_factor(&FactorKind::Totp).await);
    ///
    /// let asked = service.begin_step_up(&session, vec![FactorKind::Totp]).await?;
    /// assert_eq!(asked, FactorKind::Totp);
    /// assert!(!session.is_authenticated().await, "not until the code is in");
    ///
    /// let code = FactorCredential::OtpCode("745690".into());
    /// let outcome = service.verify_factor(&code, &session).await?;
    /// assert!(matches!(outcome, FactorOutcome::Authenticated));
    /// assert!(session.has_completed_factor(&FactorKind::Totp).await);
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(skip(self, session))]
    pub async fn begin_step_up(
        &self,
        session: &AuthSession,
        factors: Vec<FactorKind>,
    ) -> Result<FactorKind, AuthnError<I::Error>> {
        self.begin_step_up_with(session, factors, None).await
    }

    /// Begin the step-up a refusal named: the factor of `step_up` and, for a
    /// FIDO2 step-up, the ceremony it names, which the step's
    /// [`prepare_factor`](Self::prepare_factor) challenge runs instead of
    /// the login ceremony.
    ///
    /// `step_up` is what `require_authz!` or
    #[cfg_attr(
        feature = "authz",
        doc = "[`AuthzSession::require_with_step_up`](crate::authz::AuthzSession::require_with_step_up)"
    )]
    #[cfg_attr(not(feature = "authz"), doc = "`AuthzSession::require_with_step_up`")]
    /// answered (`StepUp::from_str` of the `step_up` field). A client that
    /// sends back a weaker one gains nothing: the action is decided again on
    /// what the step-up recorded. Otherwise as [`begin_step_up`](Self::begin_step_up)
    /// with one factor.
    #[tracing::instrument(skip(self, session))]
    pub async fn begin_step_up_for(
        &self,
        session: &AuthSession,
        step_up: &crate::authn::assurance::StepUp,
    ) -> Result<FactorKind, AuthnError<I::Error>> {
        self.begin_step_up_with(
            session,
            vec![step_up.factor_kind()],
            step_up.fido2_ceremony(),
        )
        .await
    }

    async fn begin_step_up_with(
        &self,
        session: &AuthSession,
        factors: Vec<FactorKind>,
        ceremony: Option<&crate::authn::factor::Fido2Ceremony>,
    ) -> Result<FactorKind, AuthnError<I::Error>> {
        session.require_checked().await?;
        if factors.is_empty() {
            return Err(AuthnError::NoFlow);
        }
        let Some(snapshot) = session.snapshot().await else {
            return Err(AuthnError::NoFlow);
        };
        let (user_id, tenant_id) = (snapshot.user_id, snapshot.tenant_id);

        // Only a factor the user can complete is asked for.
        let scope = AuthnScope::User { tenant_id, user_id };
        let mut enrolled = Vec::with_capacity(factors.len());
        for kind in factors {
            // One named twice is one alternative, and the step is stored.
            if enrolled.contains(&kind) {
                continue;
            }
            let present = self
                .inner
                .factors
                .resolve_factor(&scope, kind.clone())
                .await
                .map_err(AuthnError::Store)?
                .is_some_and(|resolved| resolved.config.holds_credential());
            if present {
                enrolled.push(kind);
            } else {
                tracing::debug!(user_id = %user_id, factor = %kind, "step-up: factor not enrolled");
            }
        }
        let Some(first) = enrolled.first().cloned() else {
            tracing::warn!(user_id = %user_id, "step-up refused: none of the factors is enrolled");
            return Err(AuthnError::NoFlow);
        };
        let step = if enrolled.len() == 1 {
            FactorStep::Required(first.clone())
        } else {
            FactorStep::AnyOf(enrolled)
        };
        let steps = vec![step];

        // The stamp is computed from the store before the state moves, and
        // written in the same critical section as the move: a session
        // logged out or cleared meanwhile is refused there, and a refusal
        // leaves no stamp behind.
        let stamp = self
            .stamp_for_steps(&user_id, &tenant_id, STEP_UP_LABEL, &steps)
            .await?;
        session.clear_custom_past_cap().await;
        {
            let mut guard = session.handle().0.write().await;
            let same_user = guard.data.auth_state.pending_user_id() == Some(&user_id)
                && guard.data.auth_state.tenant_id() == Some(&tenant_id);
            if !same_user || !guard.data.auth_state.is_authenticated() {
                return Err(AuthnError::NoFlow);
            }
            // The stamp and the step-up's own ceremony (or none, so the
            // login ceremony applies) are written in one edit before the
            // state moves: records that do not fit the session refuse the
            // step-up and leave the session as it was. What an earlier login
            // or step-up left for its step goes with them, a passkey
            // challenge it issued and did not use among it: that was not
            // issued for this step-up, which may ask for a stricter ceremony.
            let before = guard.data.custom.clone();
            let recorded = guard.edit_custom(|custom| {
                for key in crate::session::data::STEP_STATE_KEYS {
                    custom.remove(key);
                }
                if let Some(ceremony) = ceremony {
                    let key = crate::session::data::STEP_UP_CEREMONY_KEY;
                    custom.insert(key.to_owned(), serde_json::json!(ceremony));
                }
                custom.insert(super::flow::FLOW_KEY.to_owned(), stamp);
            });
            if recorded.is_none() {
                tracing::warn!("{}", super::flow::STAMP_DOES_NOT_FIT);
                return Err(AuthnError::NoFlow);
            }
            if !guard.data.auth_state.begin_step_up(steps) {
                guard.data.custom = before;
                return Err(AuthnError::NoFlow);
            }
            guard.modified = true;
        }
        Ok(first)
    }
}
