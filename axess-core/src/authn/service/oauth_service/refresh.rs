//! OAuth refresh-token flow: exchanges a stored refresh token at the IdP
//! for fresh access/ID tokens and updated [`OAuthClaims`].
//!
//! Distinct from the session/HTTP refresh-token flow in
//! [`crate::session::refresh`]: that path issues axess's own refresh
//! tokens against axess sessions; this path delegates to the upstream
//! IdP's `/token` endpoint with the IdP's refresh token.

use super::scoped::Scope;
use crate::authn::service::RequestAuthnService;
use crate::authn::{
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::{FactorKind, FederatedProvider},
    store::{FactorStore, IdentityStore},
};

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The refresh of [`ScopedOAuth`](super::ScopedOAuth); `scope` says whose
    /// provider `provider_name` names.
    #[tracing::instrument(
        name = "refresh_oauth_token",
        skip(self, scope, provider_name, refresh_token, expected_subject, original_nonce, dpop_key),
        fields(provider_name = %super::logged_provider_name(provider_name))
    )]
    pub(super) async fn refresh_scoped(
        &self,
        scope: &Scope,
        provider_name: &str,
        refresh_token: &str,
        expected_subject: &str,
        original_nonce: Option<&str>,
        dpop_key: Option<&axess_factors::oauth::DpopKey>,
    ) -> Result<axess_factors::oauth::RefreshOutcome, axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::OAuthError;

        // Every early-return below records a Failure event with a
        // distinguishing reason tag. The original implementation only
        // emitted on the happy path, so SOC dashboards saw no signal for
        // repeated refresh-token failures (a brute-force or
        // stolen-refresh-token signal). Reasons used:
        //   * `token_refresh_no_token`       ; empty refresh_token
        //   * `token_refresh_unknown_provider`; provider_name not registered
        //   * `token_refresh_provider_rejected`; IdP rejected the token
        //   * `token_refresh_dpop_key_missing`; a binding provider, no key
        // Success continues to record `token_refresh` so the two are
        // distinguishable in the audit stream.

        if refresh_token.is_empty() {
            let kind = self.unresolved_provider_kind(scope, provider_name).await;
            self.record_scoped_oauth_failure(AuthFailureReason::TokenRefreshNoToken, kind, scope)
                .await?;
            return Err(OAuthError::NoRefreshToken);
        }

        // The provider and the kind its rows record come from one read, so a
        // change of the configuration in between cannot mislabel a row.
        let (provider, kind) = match self.scoped_provider_with_kind(scope, provider_name).await {
            Ok(found) => found,
            Err(e) => {
                let reason = if matches!(e, OAuthError::UnknownProvider(_)) {
                    AuthFailureReason::TokenRefreshUnknownProvider
                } else {
                    AuthFailureReason::TokenRefreshProviderRejected
                };
                let unresolved = self.unresolved_provider_kind(scope, provider_name).await;
                self.record_scoped_oauth_failure(reason, unresolved, scope)
                    .await?;
                return Err(e);
            }
        };

        let signer = dpop_key.map(|key| axess_factors::oauth::DpopSigner {
            key,
            rng: &*self.inner.rng,
        });
        let outcome = match provider
            .refresh_token(refresh_token, expected_subject, original_nonce, signer)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                // A refusal before anything was sent is the caller's fault,
                // not the IdP's verdict on the token: a SOC reading
                // "provider rejected" would chase a stolen token.
                let reason = if matches!(
                    e,
                    OAuthError::DpopKeyRequired | OAuthError::DpopKeyAlgorithm { .. }
                ) {
                    AuthFailureReason::TokenRefreshDpopKeyMissing
                } else {
                    AuthFailureReason::TokenRefreshProviderRejected
                };
                self.record_scoped_oauth_failure(reason, kind, scope)
                    .await?;
                return Err(e);
            }
        };

        // The IdP subject is never a local user id; the row names the user
        // and tenant the scope was given (`attributed_to`, `oauth_in_tenant`, or
        // the authenticated session behind `oauth_for_session`).
        let (user, tenant) = scope.attribution();
        self.emit_audit(
            AuthEventBuilder::success(AuthEventType::LoginAttempt)
                .maybe_attributed_to(user, tenant)
                .with_factor(FactorKind::Federated(kind))
                .with_error(AuthFailureReason::TokenRefresh),
        )
        .await
        .map_err(|e| OAuthError::AuditStore(e.to_string()))?;

        Ok(outcome)
    }

    /// Record the failure of a scoped helper (a refresh or a UserInfo call)
    /// as a `LoginAttempt` failure row with `reason`.
    ///
    /// Mirrors [`record_oauth_failure`](super::login::RequestAuthnService::record_oauth_failure)
    /// but session-free: the helpers are called with a provider name and a
    /// token, and the user and tenant the scope was given. `provider` is the
    /// resolved provider's kind, or, while the name has not resolved,
    /// [`unresolved_provider_kind`](Self::unresolved_provider_kind).
    pub(super) async fn record_scoped_oauth_failure(
        &self,
        reason: AuthFailureReason,
        provider: FederatedProvider,
        scope: &Scope,
    ) -> Result<(), axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::OAuthError;
        let (user, tenant) = scope.attribution();
        self.emit_audit(
            AuthEventBuilder::failure(AuthEventType::LoginAttempt)
                .maybe_attributed_to(user, tenant)
                .with_factor(FactorKind::Federated(provider))
                .with_error(reason),
        )
        .await
        .map_err(|e| OAuthError::AuditStore(e.to_string()))
    }
}
