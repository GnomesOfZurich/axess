//! Passkey deletion.

use super::RequestAuthnService;
use crate::authn::service::detached::{answer_in_time, run_to_end, write_in_time};
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    factor::FactorKind,
    store::{FactorStore, IdentityStore},
    types::AuthnScope,
};
use crate::session::extractor::AuthSession;

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Delete a FIDO2 credential by its credential ID.
    ///
    /// `session` must be authenticated as `user`, recently enough for
    /// [`Fido2Options::max_authn_age`](crate::authn::factor::Fido2Options::max_authn_age)
    /// when one is set, and not impersonated; a session pending signup
    /// cannot delete. Any other session is refused with
    /// [`AuthnError::NoFlow`] and a failed audit row, and nothing is deleted.
    /// An account that may not log in is refused as an enrolment is
    /// ([`AuthnError::Locked`] or [`AuthnError::NotActive`], with a
    /// `FactorDisabled` row): its credentials are frozen with it.
    ///
    /// Once the passkey is removed its `FactorDisabled` row is written and
    /// its credential-id claim given back. A row that cannot be written is
    /// the error returned, after the claim was released, and is logged at
    /// error level as a removal without its row; a release the store
    /// refuses, or does not answer within ten seconds, is logged and does not
    /// fail the call.
    ///
    /// A factor store that does not answer the removal within ten seconds is
    /// [`AuthnError::ExternalService`]. The write goes on for five minutes: the
    /// passkey may be removed all the same, and its row is written and its
    /// claim given back when it is.
    #[tracing::instrument(skip(self, user, session, credential_id))]
    pub async fn delete_fido2_credential(
        &self,
        user: &crate::authn::types::User,
        session: &AuthSession,
        credential_id: &webauthn_rs::prelude::CredentialID,
        min_remaining: usize,
    ) -> Result<bool, AuthnError<I::Error>> {
        session.require_checked().await?;
        self.require_enrolment_context(user, session, AuthEventType::FactorDisabled)
            .await?;
        let status = self.current_account_status(&user.id).await?;
        if !status.allows_login() {
            return Err(self
                .refuse_inactive_account(user, status, AuthEventType::FactorDisabled, Some(session))
                .await);
        }
        // From the write on, the row that says so must follow whatever the
        // caller does: on a task of its own, which this future waits for.
        let removal = Removal {
            user: user.clone(),
            by: session.session_key().await,
            id: credential_id.clone(),
        };
        let service = self.clone();
        run_to_end("a passkey deletion", async move {
            service.remove_passkey(removal, min_remaining).await
        })
        .await?
    }

    /// Take the passkey out of the user's list and do what follows
    /// ([`passkey_removed`](Self::passkey_removed)); `false` when it was not
    /// there or is one of the last `min_remaining`. What follows is done for a
    /// store that answers too late for the caller as well.
    pub(super) async fn remove_passkey(
        &self,
        removal: Removal,
        min_remaining: usize,
    ) -> Result<bool, AuthnError<I::Error>> {
        let removing = {
            let (service, id) = (self.clone(), removal.id.clone());
            let user_scope = AuthnScope::User {
                tenant_id: removal.user.tenant_id,
                user_id: removal.user.id,
            };
            // A failed read or write is an error to the caller, and `Ok(true)`
            // is returned only once the swap that removes the credential has
            // been committed.
            async move {
                service
                    .update_fido2_credentials(&user_scope, |credentials| {
                        let original_len = credentials.len();
                        credentials.retain(|c| *c.cred_id() != id);
                        if credentials.len() == original_len || credentials.len() < min_remaining {
                            return None;
                        }
                        Some(())
                    })
                    .await
            }
        };
        let (service, late) = (self.clone(), removal.clone());
        let late = move |removed: Result<Option<()>, AuthnError<I::Error>>| async move {
            match removed {
                // Logs what of it fails.
                Ok(Some(())) => drop(service.passkey_removed(&late).await),
                Ok(None) => {}
                Err(error) => tracing::error!(
                    user_id = %late.user.id,
                    %error,
                    "a passkey deletion failed after its caller had been answered"
                ),
            }
        };
        match write_in_time("the factor store", removing, late).await?? {
            Some(()) => self.passkey_removed(&removal).await,
            None => Ok(false),
        }
    }

    /// Write the `FactorDisabled` row of a passkey that was removed, and give
    /// its claim back.
    async fn passkey_removed(&self, removal: &Removal) -> Result<bool, AuthnError<I::Error>> {
        let Removal { user, by, id } = removal;
        // The passkey is gone once the swap committed, so the row that says
        // the factor was disabled is written now, before anything that could
        // still fail. A row that cannot be written does not stop the claim
        // from being given back: the passkey is removed either way.
        let audited = self
            .emit_audit(
                AuthEventBuilder::success(AuthEventType::FactorDisabled)
                    .attributed_to(&user.id, &user.tenant_id)
                    .with_factor(FactorKind::Fido2)
                    .with_session(*by),
            )
            .await;

        // The id is free to register again, to this user or another. A
        // release the store refuses, or leaves unanswered, does not undo the
        // removal: the deletion is a success, and the held id is logged so an
        // operator can free it.
        let releasing =
            self.inner
                .factors
                .release_fido2_credential(&user.tenant_id, &user.id, id.as_slice());
        let released = answer_in_time("the factor store", releasing)
            .await
            .and_then(|answer| answer.map_err(AuthnError::Store));
        if let Err(error) = released {
            tracing::warn!(
                tenant_id = %user.tenant_id,
                user_id = %user.id,
                error = %error,
                "passkey deleted but its credential-id claim could not be released; the id \
                 stays held by this user until the store releases it"
            );
        }

        // The caller learns the row is missing, and the log says what the
        // error alone does not: the passkey is already removed.
        if let Err(error) = audited {
            tracing::error!(
                tenant_id = %user.tenant_id,
                user_id = %user.id,
                error = %error,
                "passkey removed but its FactorDisabled audit row could not be written"
            );
            return Err(error);
        }

        Ok(true)
    }
}

/// A passkey to remove: whose it is, the session that asks for it, and its
/// credential id.
#[derive(Clone)]
pub(super) struct Removal {
    pub(super) user: crate::authn::types::User,
    pub(super) by: crate::session::id::SessionKey,
    pub(super) id: webauthn_rs::prelude::CredentialID,
}
