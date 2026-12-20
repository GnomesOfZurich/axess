//! Verifying a factor against a stored secret (a password hash, a TOTP
//! seed, recovery codes): what [`verify_factor`](super::super::RequestAuthnService::verify_factor)
//! does once the guess is reserved.

use super::super::factor_secrets;
use super::super::outcomes::FactorOutcome;
use super::super::verification::{VerifyOutcome, verify_credential_blocking};
use super::PreparedFactorStep;
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::{FactorCredential, FactorKind},
    ids::{TenantId, UserId},
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;
use axess_factors::password::StoredHashCost;

impl<I, F> super::super::RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Open the factor's secret, verify the credential against it, persist
    /// what the verification changed and, on a pass, give back the reserved
    /// guess and advance the flow. A failure is recorded against the guess
    /// `reserved` holds.
    pub(super) async fn verify_local_factor(
        &self,
        credential: &FactorCredential,
        session: &AuthSession,
        user_id: &UserId,
        tenant_id: &TenantId,
        step: PreparedFactorStep,
        reserved: Option<u32>,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        let PreparedFactorStep {
            current_kind,
            user_scope,
            resolved_from,
            config,
        } = step;

        let cipher = self.inner.factor_secret_cipher.as_deref();
        let opened = factor_secrets::open(
            cipher,
            &config,
            &resolved_from,
            &user_scope,
            &current_kind,
        )
        .map_err(|e| {
            tracing::error!(error = %e, factor = %current_kind, "factor secret cannot be opened");
            AuthnError::Internal(e.to_string())
        })?;

        self.inner.metrics.factors.factor_attempt();
        // A stored hash under a cost the service does not name is never
        // checked: it answers as an unknown identifier does.
        let checked_cost = match self.password_check(credential, &opened.verify) {
            PasswordCheck::At(cost) => Some(cost),
            PasswordCheck::NotPassword => None,
            PasswordCheck::Unusable(password) => {
                return self
                    .refuse_unusable_password_hash(
                        password,
                        session,
                        user_id,
                        tenant_id,
                        &current_kind,
                        reserved,
                    )
                    .await;
            }
        };
        let outcome = verify_credential_blocking(
            &self.inner.kdf,
            credential,
            &opened.verify,
            &current_kind,
            self.inner.clock.now(),
            &self.inner.recovery_peppers,
        )
        .await?;

        // A wrong password spends the work of every refusal: its own check
        // and a run at each other cost the service names (see
        // `with_previous_argon2_costs`).
        if let (VerifyOutcome::Fail, FactorCredential::Password(password), Some(checked)) =
            (&outcome, credential, checked_cost)
        {
            self.burn_password_work_after(password.as_ref(), checked)
                .await?;
        }

        let close = |updated: crate::authn::factor::FactorConfig| -> Result<crate::authn::factor::FactorConfig, AuthnError<I::Error>> {
            factor_secrets::close(cipher, self.inner.allow_plaintext_factor_secrets, &opened, updated, &user_scope, &current_kind)
                .map_err(|e| {
                    tracing::error!(error = %e, factor = %current_kind, "factor secret cannot be sealed");
                    AuthnError::Internal(e.to_string())
                })
        };

        if let VerifyOutcome::FailWithUpdate(updated_config) = &outcome {
            let updated_config = close(updated_config.clone())?;
            self.persist_fail_with_update(&user_scope, current_kind.clone(), &updated_config)
                .await?;
        }

        if matches!(
            outcome,
            VerifyOutcome::Fail | VerifyOutcome::FailWithUpdate(_)
        ) {
            return self
                .record_factor_failure_after(reserved, user_id, tenant_id, &current_kind, session)
                .await;
        }

        if let VerifyOutcome::PassWithUpdate(updated_config) = outcome {
            if let crate::authn::factor::FactorConfig::RecoveryCodes(codes) = &updated_config
                && codes.under_previous_pepper
            {
                // The set is sealed under a retired secret and cannot be
                // re-keyed; the application has the user regenerate it.
                self.inner
                    .metrics
                    .factors
                    .recovery_codes_under_previous_pepper();
                tracing::warn!(
                    user_id = %user_id,
                    "recovery code matched under the previous pepper; the set should be regenerated"
                );
            }
            let updated_config = close(updated_config)?;
            let swapped = self
                .persist_pass_with_update(&user_scope, &config, &resolved_from, updated_config)
                .await?;
            if !swapped {
                // Concurrent verification spent the same step/counter
                // first; treat as a replay: audited, counted against the
                // lockout and rejected like any other failed guess.
                return self
                    .record_factor_failure_after(
                        reserved,
                        user_id,
                        tenant_id,
                        &current_kind,
                        session,
                    )
                    .await;
            }
        }

        // Counted once the pass stands: a swap lost to a concurrent request
        // is a failure, answered above.
        self.inner.metrics.factors.factor_success();

        // The throttle is cleared when the whole login completes, not here:
        // a factor that passes must not wipe the delay that wrong guesses
        // at a later factor have earned.
        self.release_guess(reserved, user_id).await;
        self.rehash_outdated_password(credential, &config, &resolved_from, user_id, tenant_id)
            .await;

        session
            .advance_factor(
                crate::authn::assurance::FactorAssurance::for_kind(
                    current_kind.clone(),
                    self.inner.clock.now(),
                ),
                &self.inner.preserved_custom_keys,
            )
            .await;
        self.complete_factor_step(user_id, tenant_id, session).await
    }

    /// Where a password check of `credential` against `config` stands: at
    /// the cost the stored hash was made under, when the service names it;
    /// [`Unusable`](PasswordCheck::Unusable) when it does not; or no password
    /// check at all.
    fn password_check<'c>(
        &self,
        credential: &'c FactorCredential,
        config: &crate::authn::factor::FactorConfig,
    ) -> PasswordCheck<'c> {
        let (
            FactorCredential::Password(password),
            crate::authn::factor::FactorConfig::Password(cfg),
        ) = (credential, config)
        else {
            return PasswordCheck::NotPassword;
        };
        let hardening = &self.inner.hardening;
        match axess_factors::password::classify_password_hash(
            cfg.hash.as_ref(),
            hardening.argon2_cost,
            &hardening.previous_argon2_costs(),
        ) {
            StoredHashCost::Current => PasswordCheck::At(hardening.argon2_cost),
            StoredHashCost::Earlier(cost) => PasswordCheck::At(cost),
            StoredHashCost::Unusable => PasswordCheck::Unusable(password.as_ref()),
        }
    }

    /// Refuse a password against a stored hash the service does not verify
    /// (under a cost it does not name, or not Argon2id) as an unknown
    /// identifier is refused: the work of
    /// [`burn_password_check`](Self::burn_password_check) and
    /// [`InvalidCredential`](FactorOutcome::InvalidCredential), with no check
    /// at the stored parameters. The guess is given back, as an unknown
    /// identifier counts none; the failed row names the hash unusable and
    /// the metric counts it, so the operator has the account reset.
    async fn refuse_unusable_password_hash(
        &self,
        password: &str,
        session: &AuthSession,
        user_id: &UserId,
        tenant_id: &TenantId,
        kind: &FactorKind,
        reserved: Option<u32>,
    ) -> Result<FactorOutcome, AuthnError<I::Error>> {
        self.inner.metrics.factors.factor_failure();
        self.inner.metrics.factors.password_hash_unusable();
        // No log line: the guess is given back, so nothing bounds how often
        // a caller repeats this; the row and the metric are the signal.
        self.release_guess(reserved, user_id).await;
        self.burn_password_check(password).await?;
        if let Err(e) = self
            .record_audit_carrying_on(
                AuthEventBuilder::failure(AuthEventType::FactorVerified)
                    .attributed_to(user_id, tenant_id)
                    .with_factor(kind.clone())
                    .with_session(session.session_key().await)
                    .with_error(AuthFailureReason::PasswordHashUnusable),
            )
            .await
        {
            tracing::error!(
                user_id = %user_id,
                error = %e,
                "failed to record the refusal of a password against an unusable hash"
            );
        }
        Ok(FactorOutcome::InvalidCredential)
    }
}

/// Where the check of a credential against a stored factor stands, before it
/// runs.
enum PasswordCheck<'c> {
    /// Not a password checked against a stored password hash.
    NotPassword,
    /// A password checked against a hash made under this cost, one the
    /// service names.
    At(axess_factors::Argon2Cost),
    /// This password against a stored hash the service does not verify.
    Unusable(&'c str),
}
