//! Session validity check, which `AuthGate::live` and the authorization
//! gates make, and handlers may make themselves.

use crate::authn::ids::{TenantId, UserId};
use crate::authn::store::IdentityLookup;
use crate::session::extractor::{AuthSession, ReadOnlySession};
use crate::session::layer::{SessionEndAudit, SessionEndReason};
use crate::session::store::{SessionLiveness, SessionRegistryHandle};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// Surfaces a misconfigured `AuthnService` (no session registry) on the
/// admin paths that need one.
#[derive(Debug, thiserror::Error)]
#[error(
    "no session registry configured on AuthnService; call AuthnServiceBuilder::with_registry at construction"
)]
pub struct NoSessionRegistryError;

/// Why [`AuthnService::active_sessions`](super::AuthnService::active_sessions)
/// could not list a user's sessions.
#[derive(Debug, thiserror::Error)]
pub enum ActiveSessionsError {
    /// No session registry is configured.
    #[error(transparent)]
    NoRegistry(#[from] NoSessionRegistryError),
    /// The registry could not answer.
    #[error("session registry could not list the user's sessions: {0}")]
    Registry(crate::session::store::RevocationError),
}

/// Whether the session is valid could not be found out: the session store,
/// the session registry or the identity store did not answer.
///
/// It is neither a valid session nor an invalid one, so a caller lets nothing
/// through and does not tell the person that they are signed out. The session
/// is not ended: it is judged again on the next request. As a response it is
/// `503 Service Unavailable` with a `Retry-After`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("whether the session is valid could not be checked: a store did not answer")]
pub struct SessionUnverified;

impl axum::response::IntoResponse for SessionUnverified {
    fn into_response(self) -> axum::response::Response {
        crate::unavailable::response()
    }
}

#[cfg(feature = "oauth")]
impl From<SessionUnverified> for axess_factors::oauth::OAuthError {
    fn from(_: SessionUnverified) -> Self {
        Self::SessionUnverified
    }
}

/// Cloneable, non-generic handle that checks a session's authentication
/// state and (when wired) its registry entry and tenant: what
/// [`AuthGate::live`](crate::stack::AuthGate::live) and the authorization
/// gates ask before they admit a request.
#[derive(Clone)]
pub struct SessionValidator {
    pub(super) registry: Option<Arc<dyn SessionRegistryHandle>>,
    pub(super) identity: Option<Arc<dyn IdentityHandle>>,
    /// Told of a session the validator ends when no session layer stands
    /// behind the handle to record it.
    pub(super) audit: Arc<dyn SessionEndAudit>,
}

/// What the validator finds a session to be, with the cause when it is not
/// valid.
enum Verdict {
    Valid,
    /// Not authenticated: a guest, a login in progress, a step-up that has
    /// not completed. Nothing to end.
    NotSignedIn,
    /// The registry does not hold the session.
    NotRegistered,
    /// The registry holds the session, an impersonation, and no longer the
    /// entry of the administrator who began it.
    ImpersonationNotRegistered,
    /// The identity store does not confirm the tenant the session names.
    TenantNotConfirmed,
    /// A store that had to say did not answer. Nothing to end.
    Unverified,
}

/// What the identity store says of the tenant a session names.
enum TenantCheck {
    Confirmed,
    NotConfirmed,
    /// The store did not answer.
    Unknown,
}

impl SessionValidator {
    /// Answers `true` when the session is authenticated, present in the
    /// registry (if configured) under the key the registry holds it under
    /// ([`ReadOnlySession::registered_key`]), and (if configured) carries the
    /// user's current `tenant_id`. An impersonation must be held in the
    /// registry by the administrator who began it as well. It reads the session only, so a gate
    /// before CSRF asks it with its `ReadOnlySession`, and a handler with
    /// `&session` of its `AuthSession`.
    ///
    /// # Errors
    ///
    /// [`SessionUnverified`] when a store that had to say did not answer.
    #[tracing::instrument(skip(self, session))]
    pub async fn is_valid(&self, session: &ReadOnlySession) -> Result<bool, SessionUnverified> {
        match self.verdict(session).await {
            Verdict::Valid => Ok(true),
            Verdict::NotSignedIn
            | Verdict::NotRegistered
            | Verdict::ImpersonationNotRegistered
            | Verdict::TenantNotConfirmed => Ok(false),
            Verdict::Unverified => Err(SessionUnverified),
        }
    }

    /// The one judgement [`is_valid`](Self::is_valid) and
    /// [`enforce`](Self::enforce) read.
    async fn verdict(&self, session: &ReadOnlySession) -> Verdict {
        // Also when the request has signed someone in since: nothing of a
        // session that could not be checked is kept.
        if session.is_unverified().await {
            return Verdict::Unverified;
        }
        if !session.is_authenticated().await {
            return Verdict::NotSignedIn;
        }
        let user_id = match session.user_id().await {
            Some(id) => id,
            None => return Verdict::NotSignedIn,
        };
        // The key the registry holds: after a rotation in the same handler
        // it holds the key it held before, until the response is written.
        let sid = session.registered_key().await;
        let stated = session.tenant_id().await;
        let impersonation = session.impersonation().await;

        // The registry and the identity store are independent, so they are
        // asked together: the check costs the slower of the two round trips,
        // not their sum. Both outcomes are read before deciding.
        let registry_check = async {
            match &self.registry {
                Some(reg) => {
                    let own = reg.liveness(&user_id, &sid).await;
                    // An impersonation also stands on the administrator, as
                    // it does for the session layer.
                    let admins = match &impersonation {
                        Some(imp) if own == SessionLiveness::Valid => {
                            let anchor = imp.registry_anchor(&user_id);
                            reg.liveness(&imp.admin, &anchor).await
                        }
                        _ => SessionLiveness::Valid,
                    };
                    (own, admins)
                }
                None => (SessionLiveness::Valid, SessionLiveness::Valid),
            }
        };
        let tenant_check = async {
            let Some(identity) = &self.identity else {
                return TenantCheck::Confirmed;
            };
            let Some(stated) = stated else {
                return TenantCheck::NotConfirmed;
            };
            match identity.get_user_tenant(&user_id).await {
                Ok(Some(actual)) if actual == stated => TenantCheck::Confirmed,
                Ok(Some(actual)) => {
                    tracing::warn!(
                        user_id = %user_id,
                        session_tenant = %stated,
                        actual_tenant = %actual,
                        "session tenant_id does not match user's actual tenant; invalidating"
                    );
                    TenantCheck::NotConfirmed
                }
                Ok(None) => TenantCheck::NotConfirmed,
                Err(Unanswered) => TenantCheck::Unknown,
            }
        };
        let ((registered, admins), tenant) = tokio::join!(registry_check, tenant_check);
        // A negative answer of any decides, whatever the others said; a
        // session neither store confirms is named for the registry, whose
        // answer is the one every other check of the session reads. Without a
        // negative answer, one that is missing leaves the session unverified:
        // it is let through no more than an invalid one, and it is not ended.
        match (registered, admins, tenant) {
            (SessionLiveness::Gone, _, _) => Verdict::NotRegistered,
            (_, SessionLiveness::Gone, _) => Verdict::ImpersonationNotRegistered,
            (_, _, TenantCheck::NotConfirmed) => Verdict::TenantNotConfirmed,
            (SessionLiveness::Unknown, _, _)
            | (_, SessionLiveness::Unknown, _)
            | (_, _, TenantCheck::Unknown) => Verdict::Unverified,
            (SessionLiveness::Valid, SessionLiveness::Valid, TenantCheck::Confirmed) => {
                Verdict::Valid
            }
        }
    }

    /// [`is_valid`](Self::is_valid), and when an authenticated session fails
    /// the check, end it through the session layer's ending protocol: the
    /// handle is a guest's at once, and the stored session is claimed,
    /// recorded and removed as the response is written, with the reason
    /// `session_not_registered` (the registry no longer holds it),
    /// `impersonation_not_registered` (nor the administrator's entry for it) or
    /// `session_tenant_not_confirmed` (the identity store does not confirm
    /// its tenant). With no session layer behind the handle the record goes
    /// to the validator's own sink, the service's
    /// ([`AuthnService::session_end_audit`](super::AuthnService::session_end_audit)).
    /// A session that is not authenticated (a guest, a login in progress, a
    /// step-up that has not completed) is refused and ends nothing, and so
    /// does one that could not be checked.
    ///
    /// [`AuthGate::live`](crate::stack::AuthGate::live) and the
    /// authorization gates make the same judgement and end the same
    /// sessions, reading the session read only, so they stand before CSRF
    /// as well; call this from a handler, or a gate inside CSRF, that needs
    /// the same behaviour.
    ///
    /// # Errors
    ///
    /// [`SessionUnverified`] when a store that had to say did not answer.
    pub async fn enforce(&self, session: &AuthSession) -> Result<bool, SessionUnverified> {
        self.enforce_read_only(session).await
    }

    /// [`enforce`](Self::enforce) for axess's gates, which may stand before
    /// CSRF and hold the session read-only. The one write it makes ends a
    /// session that no longer authenticates anyone, through the session
    /// layer's ending protocol, so a cross-site request cannot turn it to
    /// its own use.
    pub(crate) async fn enforce_read_only(
        &self,
        session: &ReadOnlySession,
    ) -> Result<bool, SessionUnverified> {
        let reason = match self.verdict(session).await {
            Verdict::Valid => return Ok(true),
            Verdict::NotSignedIn => return Ok(false),
            Verdict::Unverified => return Err(SessionUnverified),
            Verdict::NotRegistered => SessionEndReason::NotRegistered,
            Verdict::ImpersonationNotRegistered => SessionEndReason::ImpersonationNotRegistered,
            Verdict::TenantNotConfirmed => SessionEndReason::TenantNotConfirmed,
        };
        if let Some(record) = session
            .end_through_layer(reason, self.registry.clone())
            .await
            && let Err(e) = self.audit.session_ended(&record).await
        {
            tracing::error!(
                user_id = %record.user_id,
                error = %e,
                ending = record.reason.as_str(),
                "the record of a session the validator ended could not be written"
            );
        }
        Ok(false)
    }
}

/// The identity store did not answer; the error is logged where it was met.
pub(super) struct Unanswered;

pub(super) trait IdentityHandle: Send + Sync + 'static {
    fn get_user_tenant<'a>(
        &'a self,
        user_id: &'a UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Option<TenantId>, Unanswered>> + Send + 'a>>;
}

pub(super) struct IdentityWrapper<I: IdentityLookup>(pub(super) Arc<I>);

impl<I: IdentityLookup> IdentityHandle for IdentityWrapper<I> {
    fn get_user_tenant<'a>(
        &'a self,
        user_id: &'a UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Option<TenantId>, Unanswered>> + Send + 'a>> {
        Box::pin(async move {
            self.0.get_user_tenant(user_id).await.map_err(|e| {
                tracing::warn!(
                    user_id = %user_id,
                    error = %e,
                    "identity store get_user_tenant failed during tenant cross-check; \
                     the session is not verified"
                );
                Unanswered
            })
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod tenant_lookup;

#[cfg(test)]
mod ending_tests;
