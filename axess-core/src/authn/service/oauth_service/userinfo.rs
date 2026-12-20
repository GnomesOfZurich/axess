//! OIDC UserInfo endpoint passthrough.
//!
//! Thin wrapper: looks up the configured provider, validates the
//! access token isn't empty, delegates to the provider's
//! [`fetch_userinfo`](axess_factors::oauth::OAuthProvider::fetch_userinfo).
//! HTTP 401 / 403 / non-2xx errors are mapped to typed [`OAuthError`]
//! variants so callers can branch on token-expired vs
//! insufficient-scope vs other failures. Each failure writes a
//! `LoginAttempt` failure row, as a failed refresh does; a response about
//! another subject, the sign of a substituted access token, among them.
//!
//! [`OAuthError`]: axess_factors::oauth::OAuthError

use super::scoped::Scope;
use crate::authn::event::AuthFailureReason;
use crate::authn::service::RequestAuthnService;
use crate::authn::store::{FactorStore, IdentityStore};

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The UserInfo call of [`ScopedOAuth`](super::ScopedOAuth); `scope` says
    /// whose provider `provider_name` names.
    ///
    /// A failure writes a `LoginAttempt` failure row naming the provider and
    /// the scope's user and tenant, with the reason that says which:
    /// `UserinfoNoToken`, `UserinfoUnknownProvider`,
    /// `UserinfoSubjectMismatch`, `UserinfoDpopKeyMissing` (a provider that
    /// binds tokens, asked without the key or with one its profile does not
    /// permit, nothing sent) or
    /// `UserinfoProviderRejected` (anything else the provider or the source
    /// answered). A row that cannot be written fails the call with
    /// `OAuthError::AuditStore`. A UserInfo call that succeeds writes no
    /// row.
    #[tracing::instrument(
        name = "fetch_userinfo",
        skip(self, scope, provider_name, access_token, expected_subject, dpop_key),
        fields(provider_name = %super::logged_provider_name(provider_name))
    )]
    pub(super) async fn userinfo_scoped(
        &self,
        scope: &Scope,
        provider_name: &str,
        access_token: &str,
        expected_subject: &str,
        dpop_key: Option<&axess_factors::oauth::DpopKey>,
    ) -> Result<axess_factors::oauth::UserInfoClaims, axess_factors::oauth::OAuthError> {
        use axess_factors::oauth::OAuthError;

        if access_token.is_empty() {
            let kind = self.unresolved_provider_kind(scope, provider_name).await;
            self.record_scoped_oauth_failure(AuthFailureReason::UserinfoNoToken, kind, scope)
                .await?;
            return Err(OAuthError::NoAccessToken);
        }

        let (provider, kind) = match self.scoped_provider_with_kind(scope, provider_name).await {
            Ok(found) => found,
            Err(e) => {
                let reason = if matches!(e, OAuthError::UnknownProvider(_)) {
                    AuthFailureReason::UserinfoUnknownProvider
                } else {
                    AuthFailureReason::UserinfoProviderRejected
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
        let fetched = provider
            .fetch_userinfo(access_token, expected_subject, signer)
            .await;
        if let Err(e) = &fetched {
            let reason = match e {
                OAuthError::SubjectMismatch => AuthFailureReason::UserinfoSubjectMismatch,
                // Refused before anything was sent: the caller's fault, not
                // the provider's verdict on the token.
                OAuthError::DpopKeyRequired | OAuthError::DpopKeyAlgorithm { .. } => {
                    AuthFailureReason::UserinfoDpopKeyMissing
                }
                _ => AuthFailureReason::UserinfoProviderRejected,
            };
            self.record_scoped_oauth_failure(reason, kind, scope)
                .await?;
        }
        fetched
    }
}
