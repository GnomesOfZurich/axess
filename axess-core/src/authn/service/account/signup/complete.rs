//! `complete_signup`: the secret is verified, then the account a signup
//! holds in its session is created and signed in.

use super::{SIGNUP_SESSION_NOT_REGISTERED_REASON, secret_digest};
use crate::authn::service::RequestAuthnService;
use crate::authn::service::pending_entries::PendingEntries;
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::{FactorConfig, PasswordConfig},
    ids::{TenantId, UserId},
    store::{FactorStore, IdentityStore},
    types::{AuthnScope, EntityState, User},
};
use crate::session::{
    data::{AuthState, PendingSignup, WorkflowKind, WorkflowState},
    extractor::AuthSession,
};
use tracing::Instrument;

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Complete a signup flow: create the account the session holds, already
    /// active, store its password, and transition the session to
    /// [`AuthState::Authenticated`].
    ///
    /// Call this when the person returns with the secret
    /// [`begin_signup`](Self::begin_signup) minted and the application mailed
    /// to them (a link, a code). The session must be in
    /// [`PendingWorkflow`](AuthState::PendingWorkflow) state with a
    /// [`Signup`](WorkflowKind::Signup) workflow, and `secret` must match the
    /// digest stored with it, compared in constant time, before the secret's
    /// expiry. The secret is single use: completing the signup ends the
    /// workflow, and submitting the signup again replaces it.
    ///
    /// Only then is anything written: the user, in the tenant the signup
    /// named, and, when the signup set a password, its password factor at the
    /// user scope, with the hash `begin_signup` made and the rules it was
    /// admitted under. An identifier another account took after the begin
    /// answers as a wrong secret does, [`AuthnError::InvalidAssertion`], and
    /// creates nothing; the audit row says `already_exists`. A store with
    /// rows that refer to users (factors, methods) writes them after this
    /// call returns.
    ///
    /// A signup begun by an earlier release, whose account was created then
    /// as a `Candidate`, completes by activating the stored account, if it
    /// is still waiting to be.
    ///
    /// # What a failure leaves
    ///
    /// The session is registered with the session registry before the
    /// account is created, so an account is never created for a session
    /// that could not be registered. When the registry does not register the
    /// session, or the store does not create the account or store its
    /// password, nothing stays written, the session is left pending the same
    /// signup (under a new session id) and the same secret completes it on a
    /// later call. A registration that was refused is recorded as a failed
    /// `SignupCompleted` row whose reason is
    /// [`SIGNUP_SESSION_NOT_REGISTERED_REASON`].
    ///
    /// A caller that stops waiting (a timeout of the handler's own) signs
    /// nobody in. An account that was being written then is written whole, its
    /// password included, and the person signs in to it.
    ///
    /// # Errors
    ///
    /// [`AuthnError::NoFlow`] when the session is not pending a signup, or
    /// another request of the session is completing it;
    /// [`AuthnError::InvalidAssertion`] when `secret` is wrong or expired, the
    /// pending signup holds no digest, or the identifier was taken since the
    /// begin; [`AuthnError::NotActive`] when an account an earlier release
    /// created is no longer waiting to be activated; the tenant's refusal
    /// when the tenant is not active; [`AuthnError::ExternalService`] when the
    /// session registry did not register the session, or the session store did
    /// not answer as the signup was claimed, where the session is left as it
    /// was and there is no row; [`AuthnError::Store`] when the store failed,
    /// the audit write included.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime, once the secret is right: the account is
    /// written in a task of its own.
    #[tracing::instrument(skip_all)]
    pub async fn complete_signup(
        &self,
        session: &AuthSession,
        secret: &str,
    ) -> Result<(), AuthnError<I::Error>> {
        session.require_checked().await?;
        let state = session.auth_state().await;

        let (user_id, tenant_id, workflow) = match &state {
            AuthState::PendingWorkflow {
                user_id,
                tenant_id,
                workflow,
            } if workflow.kind == WorkflowKind::Signup => (*user_id, *tenant_id, workflow),
            _ => return Err(AuthnError::NoFlow),
        };

        // The proof of control: a secret only the address's owner was sent.
        let fresh = workflow
            .verification_expires_at
            .is_some_and(|at| axess_clock::Until::At(self.inner.clock.now()) < at);
        let matches = workflow
            .verification_digest
            .as_deref()
            .is_some_and(|stored| {
                crate::validation::compare_secrets(
                    stored.as_bytes(),
                    secret_digest(secret).as_bytes(),
                )
            });
        if !(fresh && matches) {
            // A signup that holds its record has stored no user to name.
            let named = workflow.signup.is_none().then_some(&user_id);
            self.refuse_signup(named, Some(&tenant_id), "verification_failed")
                .await?;
            return Err(AuthnError::InvalidAssertion);
        }

        let mut owed = None;
        let done = match &workflow.signup {
            Some(signup) => {
                let signup = signup.clone();
                self.create_signed_up_account(session, tenant_id, workflow, signup, &mut owed)
                    .await
            }
            None => {
                self.activate_candidate(session, user_id, tenant_id, workflow, &mut owed)
                    .await
            }
        };
        if let Some(mut owed) = owed {
            owed.settle();
        }
        done
    }

    /// The account a pending signup holds: the tenant read again, the
    /// identifier checked again, the session authenticated and registered,
    /// then the user created and its password stored.
    async fn create_signed_up_account(
        &self,
        session: &AuthSession,
        tenant_id: TenantId,
        workflow: &WorkflowState,
        signup: PendingSignup,
        owed: &mut Option<Box<PendingEntries>>,
    ) -> Result<(), AuthnError<I::Error>> {
        self.admit_signup_tenant(session, None, tenant_id).await?;

        // Another account may have taken the identifier since the begin.
        // The person proved control of an address, not of the identifier,
        // so the answer is the one a wrong secret gets.
        let taken = self
            .inner
            .identity
            .find_user(&signup.user.identifier, &tenant_id)
            .await
            .map_err(AuthnError::Store)?;
        if taken.is_some() {
            self.refuse_signup(None, Some(&tenant_id), "already_exists")
                .await?;
            return Err(AuthnError::InvalidAssertion);
        }

        let user_id = signup.user.id;
        let now = self.inner.clock.now();
        let sid = self
            .register_signup_session(session, (user_id, tenant_id), workflow, None, owed)
            .await?;

        // Create the user, already active: the secret was the activation.
        let mut user = signup.user;
        user.tenant_id = tenant_id;
        user.status = EntityState::Active;
        user.created_at = now;
        user.updated_at = now;
        let password = signup.password.map(|password| {
            FactorConfig::Password(PasswordConfig {
                hash: password.hash,
                rules: password.rules,
                password_id: None,
            })
        });
        if let Err(e) = self.store_account(user, password).await {
            self.undo_signup_session(session, user_id, tenant_id, workflow, &sid)
                .await;
            return Err(e);
        }

        self.record_signup_completed(session, user_id, tenant_id, sid, now)
            .await
    }

    /// Create `user` and store its password, both or neither. They are written
    /// in a task of their own: a caller that stops waiting between the two
    /// would leave an account that holds the identifier and that nobody can
    /// sign in to.
    async fn store_account(
        &self,
        user: User,
        password: Option<FactorConfig>,
    ) -> Result<(), AuthnError<I::Error>> {
        let service = self.service.clone();
        let writing = async move {
            let (user_id, tenant_id) = (user.id, user.tenant_id);
            let (identity, factors) = (&service.inner.identity, &service.inner.factors);
            identity.create_user(user).await?;
            let Some(password) = password else {
                return Ok(());
            };
            let scope = AuthnScope::User { tenant_id, user_id };
            let Err(e) = factors.save_factor(&scope, password).await else {
                return Ok(());
            };
            // An account without the password it signed up with could not
            // sign in; it is removed, and the signup stays pending.
            if let Err(undo) = identity.delete_user(&user_id).await {
                tracing::error!(
                    user_id = %user_id,
                    error = %undo,
                    "complete_signup: the password was not stored and the new account \
                     could not be removed"
                );
            }
            Err(e)
        };
        match tokio::spawn(writing.in_current_span()).await {
            Ok(written) => written.map_err(AuthnError::Store),
            Err(join) if join.is_panic() => std::panic::resume_unwind(join.into_panic()),
            Err(_) => Err(AuthnError::ExternalService(
                "the runtime shut down while the account was written".to_owned(),
            )),
        }
    }

    /// A signup an earlier release began, whose account it created as a
    /// `Candidate`: activated when still waiting to be.
    async fn activate_candidate(
        &self,
        session: &AuthSession,
        user_id: UserId,
        tenant_id: TenantId,
        workflow: &WorkflowState,
        owed: &mut Option<Box<PendingEntries>>,
    ) -> Result<(), AuthnError<I::Error>> {
        // Only a user still waiting to be activated is activated. The
        // workflow state in the session is a snapshot; between
        // `begin_signup` and now an administrator may have suspended the
        // account, and activating it here would undo that.
        let status = self.current_account_status(&user_id).await?;
        if !matches!(status, EntityState::Candidate | EntityState::Pending(_)) {
            self.leave_guest(session).await;
            self.refuse_signup(Some(&user_id), Some(&tenant_id), "not_awaiting_activation")
                .await?;
            return Err(AuthnError::NotActive(status));
        }
        self.admit_signup_tenant(session, Some(&user_id), tenant_id)
            .await?;

        let now = self.inner.clock.now();
        let sid = self
            .register_signup_session(
                session,
                (user_id, tenant_id),
                workflow,
                Some(&user_id),
                owed,
            )
            .await?;

        // Activate the user. When the store refuses, the registration is
        // undone and the signup stays pending, as above.
        if let Err(e) = self.inner.identity.activate_user(&user_id).await {
            self.undo_signup_session(session, user_id, tenant_id, workflow, &sid)
                .await;
            return Err(AuthnError::Store(e));
        }

        self.record_signup_completed(session, user_id, tenant_id, sid, now)
            .await
    }

    /// The tenant may have been suspended since `begin_signup`: its status
    /// is read again, as every login reads it, and a tenant that does not
    /// load refuses (fail closed). A refusal other than a store failure
    /// clears the session and leaves a row naming `user_id` when it is a
    /// stored user.
    async fn admit_signup_tenant(
        &self,
        session: &AuthSession,
        user_id: Option<&UserId>,
        tenant_id: TenantId,
    ) -> Result<(), AuthnError<I::Error>> {
        if let Err(refusal) = self.require_active_tenant(&tenant_id).await {
            if !matches!(refusal, AuthnError::Store(_)) {
                self.leave_guest(session).await;
                self.refuse_signup(user_id, Some(&tenant_id), "tenant_not_active")
                    .await?;
            }
            return Err(refusal);
        }
        Ok(())
    }

    /// Authenticate the session as `user_id` and register it, and return
    /// the session key registered.
    ///
    /// The session is authenticated and registered before the account is
    /// created or activated. A session the registry never learnt about is
    /// one no `invalidate_user` call could evict, so a refused registration
    /// stops the signup; stopping it here, with nothing yet written, leaves
    /// nothing done that no row explains. The id registered is the one
    /// `set_authenticated` rotates to, so the transition comes first and is
    /// taken back when a later step fails. `named` is the user the refusal
    /// row names, when one is stored. The caller settles `owed`, which ends the
    /// session should it go away before the signup is recorded.
    async fn register_signup_session(
        &self,
        session: &AuthSession,
        (user_id, tenant_id): (UserId, TenantId),
        workflow: &WorkflowState,
        named: Option<&UserId>,
        owed: &mut Option<Box<PendingEntries>>,
    ) -> Result<crate::session::SessionKey, AuthnError<I::Error>> {
        // Of two posts of the secret one completes the signup.
        self.claim_login(session, &user_id).await?;
        let now = self.inner.clock.now();
        session.set_authenticated(user_id, tenant_id, now).await;
        let sid = session.session_key().await;
        *owed = self.owe_login(session, &user_id).await;
        // The session limit is not asked for: the account a signup completes
        // is created here or was waiting to be activated, and neither has a
        // session, as an account that is not active cannot sign in. Two
        // completions that race for one activation leave two sessions, which
        // the next login holds to the limit.
        let registered = match &self.inner.registry {
            Some(reg) => {
                let admission = self.admitted_since(now);
                self.register_entry(reg.as_ref(), session, &user_id, sid, admission)
                    .await
            }
            None => true,
        };
        if registered {
            return Ok(sid);
        }
        tracing::error!(
            user_id = %user_id,
            tenant_id = %tenant_id,
            "complete_signup: the registry did not register the session; nothing is written \
             and the signup stays pending"
        );
        session
            .set_pending_workflow(user_id, tenant_id, workflow.clone())
            .await;
        self.emit_audit_at(
            AuthEventBuilder::failure(AuthEventType::SignupCompleted)
                .maybe_attributed_to(named, Some(&tenant_id))
                .with_error(AuthFailureReason::from(
                    SIGNUP_SESSION_NOT_REGISTERED_REASON,
                )),
            now,
        )
        .await?;
        Err(AuthnError::ExternalService(
            "the session registry did not register the session; the signup is still pending"
                .to_owned(),
        ))
    }

    /// Take back a registration whose account was not written, and leave
    /// the session pending the same signup.
    async fn undo_signup_session(
        &self,
        session: &AuthSession,
        user_id: UserId,
        tenant_id: TenantId,
        workflow: &WorkflowState,
        sid: &crate::session::SessionKey,
    ) {
        if let Some(reg) = &self.inner.registry {
            let during = "undoing a signup whose account was not written";
            self.end_entry(reg.as_ref(), session, (user_id, *sid), during)
                .await;
        }
        session
            .set_pending_workflow(user_id, tenant_id, workflow.clone())
            .await;
    }

    /// The success row of a completed signup. A signup that cannot be
    /// recorded does not leave an authenticated session behind.
    async fn record_signup_completed(
        &self,
        session: &AuthSession,
        user_id: UserId,
        tenant_id: TenantId,
        sid: crate::session::SessionKey,
        now: axess_clock::Timestamp,
    ) -> Result<(), AuthnError<I::Error>> {
        session.sign_in_recording(sid).await;
        if let Err(e) = self
            .emit_audit_at(
                AuthEventBuilder::success(AuthEventType::SignupCompleted)
                    .attributed_to(&user_id, &tenant_id)
                    .with_session(sid),
                now,
            )
            .await
        {
            self.refuse_login(&user_id, session).await;
            return Err(e);
        }
        session.sign_in_recorded(sid).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
