//! Signup flow: `begin_signup` + `complete_signup`.
//!
//! Two-step ceremony. `begin_signup` admits the chosen password, hashes it
//! once, keeps the account to create and the hash in the session's pending
//! signup and transitions the session to `PendingWorkflow(Signup)`; it
//! writes no user. The application sends the verification secret
//! `begin_signup` minted by email (or any other channel only the person
//! reads), then calls `complete_signup` with it, which creates the account,
//! already active, stores its password and transitions the session to
//! `Authenticated`.

mod complete;

use crate::authn::service::RequestAuthnService;
use crate::authn::service::chosen_password::chosen_password_refusal_reason;
use crate::authn::service::outcomes::{SignupOutcome, SignupVerification};
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::ZeroizedString,
    store::{FactorStore, IdentityStore},
};
use crate::session::{
    data::{PendingPassword, PendingSignup, WorkflowKind, WorkflowState},
    extractor::AuthSession,
};

/// The reason on the failed `SignupCompleted` audit row written when the
/// session registry did not register the session of a signup that was being
/// completed: the account was not created and the signup is still pending.
pub const SIGNUP_SESSION_NOT_REGISTERED_REASON: &str = "session_not_registered";

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Begin a signup flow: admit and hash the chosen password, keep the
    /// account to create in the session and transition the session to
    /// [`PendingWorkflow(Signup)`](WorkflowKind::Signup). Nothing is written
    /// to the identity or factor stores.
    ///
    /// `user` is the account to create once the address is verified; its
    /// [`status`](crate::authn::types::User::status) is not read, since
    /// [`complete_signup`](Self::complete_signup) creates the account
    /// already active, and its tenant and timestamps are set by the service.
    /// `password` is the password the person chose, or `None` for a signup
    /// that sets none (a passkey enrolled after completion, say). It is
    /// admitted under the tenant's rules
    /// ([`IdentityLookup::password_rules_for_tenant`](crate::authn::IdentityLookup::password_rules_for_tenant))
    /// and the service's breached-password check, as
    /// [`check_chosen_password`](crate::authn::service::AuthnService::check_chosen_password)
    /// admits one; a refused password answers
    /// [`SignupOutcome::PasswordRefused`], audited with its reason, before
    /// any user is looked up. An admitted one is hashed once at the
    /// service's [`Argon2Cost`](axess_factors::Argon2Cost), and the hash
    /// waits in the session for the completion to store it.
    ///
    /// The answer carries a single-use verification secret
    /// ([`SignupVerification`]), valid for
    /// [`DEFAULT_SIGNUP_VERIFICATION_TTL`](crate::authn::service::DEFAULT_SIGNUP_VERIFICATION_TTL)
    /// unless the service says otherwise; the session keeps only its digest.
    /// The application mails it to the address the person gave and calls
    /// `complete_signup` with it when they return. Send the mail off the
    /// request path (a queue, a spawned task): the time a mail server takes
    /// would otherwise tell a free identifier, which is sent a mail, from a
    /// taken one, which is not.
    ///
    /// `tenant_identifier` is the tenant slug/domain (looked up via
    /// [`IdentityLookup::find_tenant`](crate::authn::IdentityLookup::find_tenant)).
    ///
    /// # A taken identifier
    ///
    /// An identifier that is already taken, by any account, an unverified
    /// candidate an older release created included, answers
    /// [`SignupOutcome::Started`] like a free one, after the same work: the
    /// same store calls (the tenant, its password rules, the user lookup and
    /// one audit row) and one Argon2id run at the current cost, whose hash
    /// is dropped. It leaves the session pending a signup as a free one
    /// does, under a user id that is never stored, so neither the answer,
    /// the session nor the time taken says who has an account; the refusal
    /// is audited with reason `already_exists`. A service built with
    /// [`with_signup_conflicts_revealed`](crate::authn::service::AuthnServiceBuilder::with_signup_conflicts_revealed)
    /// answers [`SignupOutcome::AlreadyExists`] instead; see that method for
    /// how the application tells the two apart privately. Submitting again
    /// begins the signup afresh, with a new secret.
    ///
    /// Because `Started` covers both, the handler tells them apart by its
    /// payload: `Some` is the verification secret of an account in flight,
    /// `None` means the identifier was taken and there is no secret to mail.
    /// It never tells them apart by
    /// [`ReadOnlySession::pending_user_id`](crate::session::ReadOnlySession::pending_user_id),
    /// which is `Some` in both cases. Send the verification mail only for a
    /// `Some` payload, and never let the response differ between the two.
    ///
    /// Only this session takes the secret, so the call requires it to be
    /// stored ([`AuthSession::must_persist`]): when the session layer cannot
    /// store it, the response is a 500.
    ///
    /// # Errors
    ///
    /// [`AuthnError::InvalidAssertion`] for an identifier, a display name or
    /// a tenant slug past its bound or not printable, before the store is
    /// asked anything; [`AuthnError::Store`] if a store operation fails;
    /// [`AuthnError::Busy`] when the executor that hashes passwords cannot
    /// take the job.
    #[tracing::instrument(
        skip(self, user, password, tenant_identifier, session),
        fields(tenant = %crate::authn::service::log_text::logged_request_text(tenant_identifier))
    )]
    pub async fn begin_signup(
        &self,
        user: crate::authn::types::User,
        password: Option<&str>,
        tenant_identifier: &str,
        session: &AuthSession,
    ) -> Result<SignupOutcome, AuthnError<I::Error>> {
        use crate::validation::{MAX_DISPLAY_NAME_BYTES, MAX_IDENTIFIER_BYTES, is_printable};

        session.require_checked().await?;

        // 0. Reject oversized or invalid inputs before hitting the database.
        // These bounds are also what bounds the pending record the session
        // holds until the completion.
        if user.identifier.is_empty()
            || user.identifier.len() > MAX_IDENTIFIER_BYTES
            || user.display_name.len() > MAX_DISPLAY_NAME_BYTES
            || tenant_identifier.is_empty()
            || tenant_identifier.len() > MAX_IDENTIFIER_BYTES
            || !is_printable(&user.identifier)
            || !is_printable(&user.display_name)
            || !crate::validation::is_acceptable_new_identifier(&user.identifier)
        {
            self.refuse_signup(None, None, "invalid_input").await?;
            return Err(AuthnError::InvalidAssertion);
        }

        // 1. Validate tenant exists and is active.
        let tenant = self
            .inner
            .identity
            .find_tenant(tenant_identifier)
            .await
            .map_err(AuthnError::Store)?;

        let tenant = match tenant {
            Some(t)
                if t.status
                    .clone()
                    .effective_at(self.inner.clock.now())
                    .allows_login() =>
            {
                t
            }
            Some(t) => {
                self.refuse_signup(None, Some(&t.id), "tenant_not_active")
                    .await?;
                return Ok(SignupOutcome::TenantNotActive);
            }
            None => {
                self.refuse_signup(None, None, "unknown_tenant").await?;
                return Ok(SignupOutcome::TenantNotActive);
            }
        };

        // 2. Admit the password under the tenant's rules and the breach
        // check. Nothing here depends on the identifier, so a refusal says
        // nothing about who has an account.
        let admitted = match password {
            Some(password) => {
                let rules = self
                    .inner
                    .identity
                    .password_rules_for_tenant(&tenant.id)
                    .await
                    .map_err(AuthnError::Store)?;
                if let Err(refusal) = self.check_chosen_password(password, &rules).await {
                    self.refuse_signup(
                        None,
                        Some(&tenant.id),
                        chosen_password_refusal_reason(refusal),
                    )
                    .await?;
                    return Ok(SignupOutcome::PasswordRefused(refusal));
                }
                Some((password, rules))
            }
            None => None,
        };

        // 3. Is the identifier taken?
        let existing = self
            .inner
            .identity
            .find_user(&user.identifier, &tenant.id)
            .await
            .map_err(AuthnError::Store)?;

        // 4. One Argon2id run at the current cost on every path: the free
        // path keeps the hash for the completion, the taken path drops it.
        let password = match admitted {
            Some((password, rules)) => Some(PendingPassword {
                hash: ZeroizedString::new(self.hash_admitted_password(password).await?),
                rules,
            }),
            None => None,
        };

        // An existing account is never handed to the caller, and nothing of
        // it is touched: a candidate an older release created holds its
        // identifier until `purge_expired_candidates` removes it, unless its
        // own session resumes the signup.
        if let Some(existing_user) = existing {
            // A signup an earlier release began, resubmitted from its own
            // session, resumes as that release resumed it.
            if let Some(resumed) = self.resume_earlier_signup(&existing_user, session).await? {
                return Ok(resumed);
            }
            // Hidden, the conflict changes the session before the row is
            // written, as a free identifier does: a row that fails leaves both
            // sessions alike.
            let answer = if self.inner.reveal_signup_conflicts {
                SignupOutcome::AlreadyExists
            } else {
                self.answer_taken_identifier(session, user, &tenant.id, password)
                    .await
            };
            self.refuse_signup(
                Some(&existing_user.id),
                Some(&existing_user.tenant_id),
                "already_exists",
            )
            .await?;
            return Ok(answer);
        }

        // 5. Keep the account to create in the tenant that was just
        // validated. The caller names the tenant by slug and cannot know its
        // id, so the `tenant_id` on the record they built is a placeholder
        // at best; trusting it would create the row in one tenant while the
        // session's pending workflow (and the existence check above) named
        // another.
        let mut user = user;
        user.tenant_id = tenant.id;
        let tenant_id = tenant.id;
        let verification = self
            .arm_signup(session, PendingSignup { user, password })
            .await;

        // 6. Record audit event. No user is stored yet, so the row names the
        // tenant and the session; the completion's row names the user.
        self.emit_audit(
            AuthEventBuilder::success(AuthEventType::SignupStarted)
                .maybe_attributed_to(None, Some(&tenant_id))
                .with_session(session.session_key().await),
        )
        .await?;

        Ok(SignupOutcome::Started(Some(verification)))
    }

    /// Delete the unverified candidate accounts an earlier release created
    /// and nobody verified, up to `limit` per call, and return how many were
    /// deleted.
    ///
    /// `begin_signup` creates no account, so it makes no candidates; a
    /// deployment upgraded from an earlier release may still hold candidate
    /// rows, and each holds its identifier until it is removed.
    /// Call this on a schedule (a timer task, a cron job) with a `limit`
    /// that bounds one pass, for example 1000, and call it again while it
    /// returns `limit`. A candidate is removed once it is older than
    /// [`with_candidate_ttl`](crate::authn::service::AuthnServiceBuilder::with_candidate_ttl),
    /// never shorter than the verification secret's lifetime, so a signup
    /// begun by the earlier release can still complete within its secret's
    /// life.
    ///
    /// Each deletion writes an `AccountDeleted` audit row naming the user.
    /// Only accounts still `Candidate` are touched.
    ///
    /// # Errors
    ///
    /// [`AuthnError::Store`] when the store fails, or the audit error when a
    /// row cannot be written: the whole batch stays deleted, and the users
    /// after the one whose row failed get none.
    pub async fn purge_expired_candidates(
        &self,
        limit: usize,
    ) -> Result<usize, AuthnError<I::Error>> {
        let ttl = self
            .inner
            .candidate_ttl
            .max(self.inner.signup_verification_ttl);
        // A lifetime longer than the range reaches back before every
        // reading: no candidate is older than it, and none is deleted.
        let now = self.inner.clock.now();
        let before = axess_clock::SignedDuration::try_from(ttl)
            .ok()
            .and_then(|ttl| now.checked_sub(ttl))
            .unwrap_or(axess_clock::Timestamp::MIN);
        let deleted = self
            .inner
            .identity
            .delete_candidates_created_before(before, limit)
            .await
            .map_err(AuthnError::Store)?;
        for user in &deleted {
            if let Some(reg) = &self.inner.registry {
                // A candidate holds no session, but a stray entry is cheap
                // to end and costs nothing to be sure of.
                crate::session::store::note_revocation(
                    reg.invalidate_user(&user.id).await,
                    "purging an expired candidate",
                );
            }
            self.emit_audit(
                AuthEventBuilder::success(AuthEventType::AccountDeleted)
                    .attributed_to(&user.id, &user.tenant_id),
            )
            .await?;
        }
        Ok(deleted.len())
    }

    /// Mint the secret that completes this signup, keep its digest and
    /// expiry with the pending record in the session's workflow, and return
    /// the secret. Setting the pending workflow rotates the session id.
    ///
    /// The status the caller gave is not kept, since the completion sets it: a
    /// suspension carries a reason of any length, for which the session's row
    /// has no room.
    async fn arm_signup(
        &self,
        session: &AuthSession,
        mut signup: PendingSignup,
    ) -> SignupVerification {
        signup.user.status = crate::authn::types::EntityState::Active;
        let (user_id, tenant_id) = (signup.user.id, signup.user.tenant_id);
        self.arm_verification(session, user_id, tenant_id, Some(signup))
            .await
    }

    /// Mint a verification secret, keep its digest and expiry in the
    /// session's pending signup workflow for `user_id` in `tenant_id`, with
    /// the pending record when there is one, and return the secret. Custom data
    /// stored under a higher cap is cleared first, as every write clears it, so
    /// that the write required here is not failed for it.
    async fn arm_verification(
        &self,
        session: &AuthSession,
        user_id: crate::authn::ids::UserId,
        tenant_id: crate::authn::ids::TenantId,
        signup: Option<PendingSignup>,
    ) -> SignupVerification {
        use base64::Engine as _;
        use zeroize::Zeroizing;
        let mut raw = Zeroizing::new([0u8; 32]);
        self.inner.rng.fill_bytes(&mut *raw);
        let secret =
            Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_slice()));
        let now = self.inner.clock.now();
        // A TTL past the range never ends; it must not fail the signup.
        let expires_at = axess_clock::Until::after(now, self.inner.signup_verification_ttl);
        let mut workflow = WorkflowState::new(WorkflowKind::Signup, 1, now)
            .with_verification(secret_digest(&secret), expires_at);
        workflow.signup = signup;
        session.clear_custom_past_cap().await;
        self.name_registry(session).await;
        session
            .set_pending_workflow(user_id, tenant_id, workflow)
            .await;
        // The secret goes out by mail, and only this session takes it. Asked
        // on every path, a taken identifier's too, so the answer of a store
        // that fails does not tell them apart.
        session.must_persist().await;
        SignupVerification { secret, expires_at }
    }

    /// Whether `session` is the one that began a signup an earlier release
    /// left pending for `user_id`: a signup workflow naming that account and
    /// carrying no pending record, the form that release stored.
    async fn resuming_earlier_signup(
        &self,
        session: &AuthSession,
        user_id: &crate::authn::ids::UserId,
    ) -> bool {
        matches!(
            session.auth_state().await,
            crate::session::data::AuthState::PendingWorkflow { user_id: pending, workflow, .. }
                if pending == *user_id
                    && workflow.kind == WorkflowKind::Signup
                    && workflow.signup.is_none()
        )
    }

    /// A signup an earlier release began, submitted again from the session
    /// that began it, resumes as that release resumed it, past the
    /// candidate's lifetime too: a row for the resubmit naming the
    /// candidate, and a fresh secret that replaces the earlier one, which
    /// cannot be recovered from its digest. The candidate itself is not
    /// touched; completing with the new secret activates it. `None` when
    /// `existing_user` is no `Candidate` or `session` is not the one that
    /// began its signup.
    async fn resume_earlier_signup(
        &self,
        existing_user: &crate::authn::types::User,
        session: &AuthSession,
    ) -> Result<Option<SignupOutcome>, AuthnError<I::Error>> {
        if !matches!(
            existing_user.status,
            crate::authn::types::EntityState::Candidate
        ) || !self
            .resuming_earlier_signup(session, &existing_user.id)
            .await
        {
            return Ok(None);
        }
        self.emit_audit(
            AuthEventBuilder::success(AuthEventType::SignupResumed)
                .attributed_to(&existing_user.id, &existing_user.tenant_id)
                .with_session(session.session_key().await),
        )
        .await?;
        let verification = self
            .arm_verification(session, existing_user.id, existing_user.tenant_id, None)
            .await;
        Ok(Some(SignupOutcome::Started(Some(verification))))
    }

    /// The answer to a taken identifier when conflicts are hidden (the
    /// default): what a free identifier gets, so neither the response nor
    /// the session says who has an account.
    ///
    /// The session is left as a free identifier leaves it, pending a signup
    /// with its record, under a user id that is never stored, and with a
    /// secret nobody is sent. Every later call then answers as it does on the
    /// free path: a wrong secret is refused the same way, and a resubmission
    /// begins the signup again. Nothing is created; the application reads
    /// that from the outcome, which carries no secret, where the caller
    /// cannot.
    async fn answer_taken_identifier(
        &self,
        session: &AuthSession,
        user: crate::authn::types::User,
        tenant_id: &crate::authn::ids::TenantId,
        password: Option<PendingPassword>,
    ) -> SignupOutcome {
        let mut never_stored = user;
        never_stored.id = crate::authn::ids::UserId::new(&self.inner.rng);
        never_stored.tenant_id = *tenant_id;
        // The verification is armed and its secret dropped unsent.
        drop(
            self.arm_signup(
                session,
                PendingSignup {
                    user: never_stored,
                    password,
                },
            )
            .await,
        );
        SignupOutcome::Started(None)
    }

    /// Leave a failed `SignupStarted` row for a refused signup, with the
    /// user and tenant it concerns when known.
    async fn refuse_signup(
        &self,
        user_id: Option<&crate::authn::ids::UserId>,
        tenant_id: Option<&crate::authn::ids::TenantId>,
        reason: &'static str,
    ) -> Result<(), AuthnError<I::Error>> {
        self.emit_audit(
            AuthEventBuilder::failure(AuthEventType::SignupStarted)
                .maybe_attributed_to(user_id, tenant_id)
                .with_error(AuthFailureReason::from(reason)),
        )
        .await
    }
}

/// Lowercase hex SHA-256 of a verification secret: what the pending workflow
/// stores in its place.
fn secret_digest(secret: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(secret.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
