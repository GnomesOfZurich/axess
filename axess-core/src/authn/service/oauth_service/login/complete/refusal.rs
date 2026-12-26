//! A completion that is refused, and the row it leaves.
//!
//! The callback's own row says that the provider vouched for the person, so a
//! refusal that left none would read as a login that worked.

use crate::authn::service::RequestAuthnService;
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::{FactorKind, FederatedProvider},
    store::{FactorStore, IdentityStore},
    types::User,
};
use crate::session::id::SessionKey;

/// Why a completion is refused: what the caller is answered, and the reason
/// for the login's row. Without a reason the answer is a store that failed, or
/// the row is written already; [`AuthnError::Locked`] is a row of its own kind.
pub(super) struct Refusal<E: std::error::Error + Send + Sync + 'static> {
    error: AuthnError<E>,
    reason: Option<AuthFailureReason>,
}

impl<E: std::error::Error + Send + Sync + 'static> Refusal<E> {
    /// A refusal answered as `error`, for `reason`.
    pub(super) fn because(reason: impl Into<AuthFailureReason>, error: AuthnError<E>) -> Self {
        Self {
            error,
            reason: Some(reason.into()),
        }
    }
}

impl<E: std::error::Error + Send + Sync + 'static> From<AuthnError<E>> for Refusal<E> {
    fn from(error: AuthnError<E>) -> Self {
        Self {
            error,
            reason: None,
        }
    }
}

/// Enforce the tenant rail when the ceremony is bound to a tenant.
///
/// Closes the gap where a buggy claims→user resolver returns a
/// user from a different tenant (common when the same external
/// email exists in two tenants and the resolver searches by
/// email alone). No check applies when the ceremony is unbound (the
/// tenant-agnostic begin path), which the callback stated beside the claim lock.
pub(super) fn enforce_oauth_ceremony_tenant<E: std::error::Error + Send + Sync + 'static>(
    user: &User,
    claims: &axess_factors::oauth::OAuthClaims,
    binding: Option<super::super::state::CeremonyTenant>,
) -> Result<(), Refusal<E>> {
    let Some(bound) = binding.filter(|bound| bound.tenant != user.tenant_id) else {
        return Ok(());
    };
    tracing::warn!(
        user_id = %user.id,
        user_tenant = %user.tenant_id,
        expected_tenant = %bound.tenant,
        provider = %super::super::super::logged_provider_name(&claims.provider),
        "OAuth completion refused; resolved user is in a different tenant than the ceremony is bound to"
    );
    Err(Refusal::because(
        AuthFailureReason::CrossTenant,
        AuthnError::CrossTenant,
    ))
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Leave the row of a refused login of `user` at a provider of `kind`, on
    /// the session it was `presented` on, and name the refusal. A row that is
    /// not written is the answer in its place.
    pub(super) async fn record_refusal(
        &self,
        refusal: Refusal<I::Error>,
        user: &User,
        kind: FederatedProvider,
        presented: SessionKey,
    ) -> AuthnError<I::Error> {
        let Refusal { error, reason } = refusal;
        let row = match (&error, reason) {
            (AuthnError::Locked { .. }, _) => AuthEventBuilder::locked(AuthEventType::LoginAttempt),
            (_, Some(reason)) => {
                AuthEventBuilder::failure(AuthEventType::LoginAttempt).with_error(reason)
            }
            (_, None) => return error,
        };
        let recorded = self
            .emit_audit(
                row.attributed_to(&user.id, &user.tenant_id)
                    .with_factor(FactorKind::Federated(kind))
                    .with_session(presented),
            )
            .await;
        match recorded {
            Ok(()) => error,
            Err(unrecorded) => unrecorded,
        }
    }
}
