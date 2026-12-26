//! The session and the registry entries of an impersonation that begins.

use crate::authn::ids::UserId;
use crate::authn::service::RequestAuthnService;
use crate::authn::service::pending_entries::PendingEntries;
use crate::authn::{
    error::AuthnError,
    event::AuthFailureReason,
    store::{FactorStore, IdentityStore},
    types::User,
};
use crate::session::extractor::{AuthSession, AuthSnapshot};
use crate::session::id::SessionKey;
use crate::session::layer::entries::SessionLimit;
use crate::session::layer::handle::SettledBy;
use crate::session::layer::lifecycle::Entry;
use crate::session::store::{MoveOutcome, RevocationError, SessionRegistryHandle};
use crate::session::{LayerSessionEnded, SessionEndReason};

/// The error a caller sees when the registry did not confirm the end of the
/// anchor entry of a failed impersonation: the entry may still be registered
/// under the administrator, counted against their sessions. It is released
/// again in the background, a bounded number of times; one that stays lasts
/// until the registry's lifetime of an entry passes without a request using
/// it, or until the administrator's sessions are ended, which ends it with
/// them.
pub(super) fn anchor_not_released<E>(error: RevocationError) -> AuthnError<E>
where
    E: std::error::Error + Send + Sync + 'static,
{
    AuthnError::ExternalService(format!(
        "the impersonation anchor was not released and may still be registered; it is \
         released again in the background: {error}"
    ))
}

/// Give the session of `admin`, read as `administrator`, the identity of
/// `target` at `now`, under a new id.
pub(super) async fn assume_target(
    session: &AuthSession,
    admin: &UserId,
    administrator: &AuthSnapshot,
    target: &User,
    now: axess_clock::Timestamp,
) {
    // Wipe any custom JSON the admin's session was carrying. Without
    // this, attacker-pre-seeded keys (OAuth PKCE_VERIFIER, CSRF_STATE,
    // app-specific flags) would persist into the impersonated identity
    // and could be used to hijack a subsequent OAuth login or bypass
    // app-level checks performed under the assumed user.
    session.clear_custom().await;

    // Set the session to the target user's identity, with the ADMIN's
    // authentication time. Stamping `now` made an impersonated session
    // look like a fresh login of the target and satisfied every
    // recent-authentication check on the strength of nothing the target
    // did.
    session
        .set_authenticated(target.id, target.tenant_id, administrator.authn_time)
        .await;
    // The marker `ReadOnlySession::impersonator` reads, part of the
    // authenticated state: the custom-data cap and `clear_custom` cannot
    // reach it, and it ends with the state.
    session.set_impersonator(*admin, now).await;
    // The session is still the one the administrator's login created:
    // its absolute age cap keeps counting from that login.
    session.keep_signed_in_at(administrator.signed_in_at).await;

    // Force a session-ID rotation so the impersonating session never
    // shares its ID with the prior admin session; relevant for any
    // downstream code that keys things by session ID.
    session.regenerate().await;
}

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// The holder of what an impersonation owes that has just given `session`
    /// the target's identity. With no layer behind the session that is the
    /// session itself and the entry of `administrator` it `began_on`, whose
    /// session ends with a call that is dropped.
    pub(super) async fn owe_impersonation(
        &self,
        session: &AuthSession,
        began_on: Entry,
        administrator: &AuthSnapshot,
    ) -> PendingEntries {
        let mut pending = PendingEntries::new(self.inner.registry.clone());
        if session.settled_by().await == SettledBy::Service {
            let (user_id, session_key) = began_on;
            // By the key the move leaves behind, the entry ends wherever a
            // call dropped midway left it.
            pending.owe(user_id, session_key);
            let before = LayerSessionEnded {
                user_id,
                tenant_id: administrator.tenant_id,
                session_key,
                impersonator: None,
                reason: SessionEndReason::RotationFailed,
                claimed_at: None,
            };
            pending
                .owe_session(session, Some(before), self.session_end_audit())
                .await;
        }
        pending
    }

    /// Register the two entries of an impersonation that has just begun, and
    /// say whether the registry holds both.
    ///
    /// The administrator's standing is the impersonation's: an entry under
    /// the administrator that the session layer reads on every request, so
    /// ending the administrator's sessions ends this one. It counts as the
    /// administrator's session, under their `limit`.
    ///
    /// `began_on` is the administrator's own entry. Behind a session layer the
    /// finish moves it to the anchor once the session is stored; with none it
    /// is moved here, and one the registry no longer holds refuses the
    /// impersonation.
    pub(super) async fn register_impersonation(
        &self,
        reg: &dyn SessionRegistryHandle,
        session: &AuthSession,
        began_on: Entry,
        target_id: &UserId,
        limit: Option<SessionLimit>,
        pending: &mut PendingEntries,
    ) -> bool {
        let Some(imp) = session.impersonation().await else {
            return false;
        };
        let anchor = (began_on.0, imp.registry_anchor(target_id));
        let own = (*target_id, session.session_key().await);
        let moves = session.settled_by().await == SettledBy::Service;
        for entry in [anchor, own] {
            let (user, key) = entry;
            pending.owe(user, key);
            let held = if moves && entry == anchor {
                self.take_over(reg, session, began_on, key).await
            } else {
                let admission = self.admitted_since(imp.since);
                self.register_entry(reg, session, &user, key, admission)
                    .await
            };
            if !held {
                return false;
            }
        }
        self.hold_to_limit(limit, session).await;
        true
    }

    /// Move the administrator's own entry to `anchor`, for a session no layer
    /// stands behind, and say whether the registry did. One it did not move
    /// ends here: the session no longer is the administrator's.
    async fn take_over(
        &self,
        reg: &dyn SessionRegistryHandle,
        session: &AuthSession,
        began_on: Entry,
        anchor: SessionKey,
    ) -> bool {
        let (admin, from) = began_on;
        let moved = match reg.move_session(&admin, &from, &anchor).await {
            Ok(MoveOutcome::Moved) => true,
            // A client that lost the answer sends the move again.
            Ok(MoveOutcome::OldGone) => {
                matches!(reg.current_key(&admin, &from).await, Ok(Some(key)) if key == anchor)
            }
            Ok(MoveOutcome::Full) => false,
            Err(e) => {
                tracing::error!(
                    user_id = %admin,
                    error = %e,
                    "the registry could not move the administrator's session"
                );
                false
            }
        };
        if moved {
            session
                .entries(|known| known.moved(admin, &from, anchor))
                .await;
        } else {
            self.end_entry(reg, session, began_on, "beginning an impersonation")
                .await;
        }
        moved
    }

    /// The session limit of the administrator, to whom the impersonation
    /// counts, with the sessions they have now: it takes over the place of one
    /// of them, and is held to the limit beside the others. A registry that
    /// cannot list their sessions refuses it, with a failed row, before their
    /// session is touched.
    pub(super) async fn administrators_limit(
        &self,
        admin_user_id: &UserId,
        target_user: &User,
        session: &AuthSession,
    ) -> Result<Option<SessionLimit>, AuthnError<I::Error>> {
        let Some(reg) = &self.inner.registry else {
            return Ok(None);
        };
        match self
            .limit_and_standing(reg.as_ref(), admin_user_id, session)
            .await
        {
            Ok(limit) => Ok(limit.map(|(limit, standing)| SessionLimit {
                stood_before: Some(standing),
                ..limit
            })),
            Err(_) => Err(self
                .refuse_impersonation(
                    admin_user_id,
                    Some(target_user),
                    AuthFailureReason::SessionNotRegistered,
                    AuthnError::NoFlow,
                )
                .await),
        }
    }

    /// Refuse an impersonation the registry did not register: end the
    /// anchor, clear the session and write the failed row. A refusal whose
    /// anchor is still registered says so, also when its row cannot be
    /// written: the entry counts against the administrator until it is
    /// ended, which the caller must learn, and the missing row is logged
    /// beside it. An anchor whose release failed is left to `pending`, which
    /// releases it again in the background.
    pub(super) async fn refuse_unregistered_impersonation(
        &self,
        session: &AuthSession,
        admin_user_id: &UserId,
        target_user: &User,
        pending: &mut PendingEntries,
    ) -> AuthnError<I::Error> {
        tracing::error!(
            admin_user_id = %admin_user_id,
            target_user_id = %target_user.id,
            "begin_impersonation: the registry did not take the impersonation, or holds as \
             many newer sessions of the administrator as the limit allows; clearing session \
             and refusing"
        );
        let released = self
            .release_impersonation_anchor(session, admin_user_id, &target_user.id, pending)
            .await;
        self.refuse_login(&target_user.id, session).await;
        let Err(release) = released else {
            return self
                .refuse_impersonation(
                    admin_user_id,
                    Some(target_user),
                    AuthFailureReason::SessionNotRegistered,
                    AuthnError::NoFlow,
                )
                .await;
        };
        if let Err(audit_error) = self
            .record_impersonation_refusal(
                admin_user_id,
                Some(target_user),
                AuthFailureReason::SessionNotRegistered,
            )
            .await
        {
            tracing::error!(
                admin = %admin_user_id,
                error = %audit_error,
                "the refusal of an impersonation whose anchor may still be registered \
                 could not be recorded"
            );
        }
        anchor_not_released(release)
    }

    /// End the entry an impersonation registered under the administrator, for
    /// an impersonation that did not stand. Read from the session before it
    /// is cleared; without it the entry would stay in the registry, counted
    /// against the administrator's sessions, until the registry's lifetime
    /// of an entry passes or their sessions are ended. The registry's
    /// refusal is returned, so the caller can say the entry is still
    /// registered, and the entry is left to `pending`, which releases it
    /// again in the background.
    pub(super) async fn release_impersonation_anchor(
        &self,
        session: &AuthSession,
        admin_user_id: &UserId,
        target_id: &UserId,
        pending: &mut PendingEntries,
    ) -> Result<(), RevocationError> {
        let (Some(reg), Some(imp)) = (&self.inner.registry, session.impersonation().await) else {
            return Ok(());
        };
        let anchor = imp.registry_anchor(target_id);
        let released = reg.invalidate_session(admin_user_id, &anchor).await;
        match released {
            Ok(_) => {
                let entry = (*admin_user_id, anchor);
                session.entries(|known| known.drop_entry(&entry)).await;
            }
            Err(_) => pending.release_later(*admin_user_id, anchor),
        }
        released.map(drop)
    }
}
