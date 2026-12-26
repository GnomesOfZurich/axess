//! FIDO2 registration: beginning and finishing the typed ceremony.

use super::deletion::Removal;
use super::{RequestAuthnService, fido2_keys};
use crate::authn::service::detached::{answer_in_time, run_to_end, write_in_time};
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    factor::{FactorConfig, FactorKind},
    store::{FactorStore, Fido2CredentialClaim, IdentityStore},
    types::AuthnScope,
};
use crate::session::extractor::AuthSession;

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Begin FIDO2 passkey registration.
    ///
    /// `session` must be authenticated as `user` (a pending signup enrols
    /// once it completes), recently enough for
    /// [`Fido2Options::max_authn_age`](crate::authn::factor::Fido2Options::max_authn_age)
    /// when one is set, and not impersonated; any other session is refused
    /// with [`AuthnError::NoFlow`] and a failed audit row.
    ///
    /// Returns the challenge for the browser. WebAuthn needs the same user
    /// handle for every credential of the user, so the handle
    /// ([`webauthn_id`](crate::authn::types::User::webauthn_id)) is read from
    /// the identity store rather than from `user`, and for a user who has
    /// none one is minted and stored there through
    /// [`IdentityAdmin::assign_webauthn_id`](crate::authn::store::IdentityAdmin::assign_webauthn_id)
    /// before the challenge goes out; the application writes no handle
    /// itself. A user the store does not hold, or a store that keeps no
    /// handles, is refused with [`AuthnError::NoFlow`].
    ///
    /// The ceremony is [`Fido2Options::registration_ceremony`](crate::authn::factor::Fido2Options::registration_ceremony);
    /// [`begin_fido2_registration_with`](Self::begin_fido2_registration_with)
    /// names one for this call. A passkey or attested-passkey registration
    /// asks for a discoverable credential as
    /// [`Fido2Options::discoverable_credential`](crate::authn::factor::Fido2Options::discoverable_credential)
    /// says.
    #[tracing::instrument(skip(self, user, session))]
    pub async fn begin_fido2_registration(
        &self,
        user: &crate::authn::types::User,
        session: &AuthSession,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        let ceremony = self.inner.fido2_options.registration_ceremony.clone();
        self.begin_fido2_registration_with(user, session, &ceremony)
            .await
    }

    /// [`begin_fido2_registration`](Self::begin_fido2_registration) running
    /// `ceremony`: a security key for an administrator who enrols hardware
    /// tokens, an attested passkey for a role that must hold one. The
    /// credential is stored typed by the ceremony, and later logins use it
    /// only through a ceremony that accepts that type
    /// ([`Fido2Ceremony::accepts`](crate::authn::factor::Fido2Ceremony::accepts)).
    /// A ceremony the provider cannot run (an attested passkey against a
    /// trust anchor it does not hold) is [`AuthnError::NoFlow`].
    ///
    /// A begin retires the registration the session held before it, whether
    /// or not it succeeds: the earlier challenge can no longer be finished.
    #[tracing::instrument(skip(self, user, session))]
    pub async fn begin_fido2_registration_with(
        &self,
        user: &crate::authn::types::User,
        session: &AuthSession,
        ceremony: &crate::authn::factor::Fido2Ceremony,
    ) -> Result<serde_json::Value, AuthnError<I::Error>> {
        session.require_checked().await?;
        // An earlier registration ends here: whatever becomes of this
        // begin, the challenge the browser already holds cannot be finished.
        self.clear_ceremony_state(session, fido2_keys::REG_STATE)
            .await;

        let fido2 = self.fido2_provider("begin a passkey registration");
        let webauthn = match &fido2 {
            Some(w) => w,
            None => return Err(AuthnError::NoFlow),
        };

        self.require_enrolment_context(user, session, AuthEventType::FactorEnabled)
            .await?;
        let status = self.current_account_status(&user.id).await?;
        if !status.allows_login() {
            return Err(self
                .refuse_inactive_account(user, status, AuthEventType::FactorEnabled, Some(session))
                .await);
        }

        let user_scope = AuthnScope::User {
            tenant_id: user.tenant_id,
            user_id: user.id,
        };
        // A failed read must not look like "no passkeys yet": the exclude
        // list would be empty and the user could register a duplicate.
        let existing = match self
            .inner
            .factors
            .load_factor(&user_scope, FactorKind::Fido2)
            .await
        {
            Ok(Some(FactorConfig::Fido2(cfg))) => cfg.credentials,
            Ok(_) => vec![],
            Err(e) => return Err(AuthnError::Store(e)),
        };

        let user_unique_id = self.webauthn_handle(user).await?;

        let exclude_ids: Vec<_> = existing.iter().map(|pk| pk.cred_id().clone()).collect();

        let (mut challenge, reg_state) = webauthn
            .start_registration(
                ceremony,
                user_unique_id,
                &user.identifier,
                &user.display_name,
                Some(exclude_ids),
            )
            .map_err(|e| {
                tracing::warn!(%ceremony, "FIDO2 registration could not start: {e:?}");
                AuthnError::NoFlow
            })?;

        // Whether the authenticator stores the credential is the browser's
        // to read; the registration state holds none of it.
        self.inner
            .fido2_options
            .discoverable_credential
            .apply(ceremony, &mut challenge);

        // The handle goes with the state: the finish holds the user's record
        // to the handle this challenge carries.
        let in_flight = RegistrationInFlight {
            handle: user_unique_id,
            state: reg_state,
        };
        let state_json = serde_json::to_value(&in_flight).map_err(|_| AuthnError::NoFlow)?;
        if !session.set_custom(fido2_keys::REG_STATE, state_json).await {
            // The ceremony state did not fit; a challenge handed out without
            // it could never be finished.
            return Err(AuthnError::NoFlow);
        }
        if let Err(unstamped) = self
            .stamp_ceremony_start(session, fido2_keys::REG_STATE)
            .await
        {
            // A ceremony that cannot be timed does not stay behind.
            self.clear_ceremony_state(session, fido2_keys::REG_STATE)
                .await;
            return Err(unstamped);
        }

        serde_json::to_value(&challenge).map_err(|_| AuthnError::NoFlow)
    }

    /// Complete FIDO2 passkey registration.
    ///
    /// Re-checks the session on the terms of
    /// [`begin_fido2_registration`](Self::begin_fido2_registration), so a
    /// session swapped, impersonated or aged out between begin and finish
    /// cannot complete the ceremony. The registry is asked once more before the
    /// passkey is stored: a session it no longer holds is refused with
    /// [`AuthnError::NoFlow`], and a registry that fails with
    /// [`AuthnError::ExternalService`]. Neither leaves an audit row.
    ///
    /// A user whose stored [`webauthn_id`](crate::authn::types::User::webauthn_id)
    /// is no longer the handle the challenge carried is refused with
    /// [`AuthnError::NoFlow`] and a failed `FactorSetup` audit row naming
    /// `user_handle_mismatch`: the credential would name a handle the user's
    /// record does not, and no passwordless login could finish with it.
    ///
    /// A credential id the user already holds is refused with
    /// [`AuthnError::NoFlow`] and nothing is stored. So is an id another user
    /// of the same tenant holds, refused through
    /// [`FactorStore::claim_fido2_credential`];
    /// that refusal also leaves a failed `FactorSetup` audit row naming
    /// `credential_held_by_another_user`; a claim the store refuses with no
    /// other holder to name (a store that keeps no passkeys) names
    /// `credential_id_claim_refused`. The claim is the store's atomic step,
    /// so two registrations racing for one id cannot both pass. A failed
    /// claim fails the registration. A credential write that fails returns
    /// its own error and keeps the claim, which stays with the user.
    ///
    /// A factor store that does not answer that write within ten seconds is
    /// [`AuthnError::ExternalService`]. The write goes on for five minutes: the
    /// passkey may be stored all the same, and its audit row is written when it
    /// is. The registry is asked again then: a passkey whose session has ended
    /// since is removed, with its `FactorDisabled` row and a failed
    /// `FactorSetup` row naming `session_not_registered`.
    ///
    /// A passkey is stored whether or not a login can begin with it. When
    /// none of the user's methods accepts `Fido2` in its first step,
    /// [`finish_discoverable_login`](Self::finish_discoverable_login) refuses
    /// the user, so the registration logs one warning with the user's id.
    /// An application that saves a passkey-only method once this call has
    /// succeeded can expect it: saved before, such a method locks out a user
    /// whose registration then fails. A security key is not warned of, as it
    /// takes no part in a passwordless login.
    #[tracing::instrument(
        skip(self, user, response, credential_name, session),
        fields(credential_name = %crate::authn::service::log_text::logged_request_text(credential_name))
    )]
    pub async fn finish_fido2_registration(
        &self,
        user: &crate::authn::types::User,
        response: &webauthn_rs::prelude::RegisterPublicKeyCredential,
        credential_name: &str,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        session.require_checked().await?;
        let fido2 = self.fido2_provider("finish a passkey registration");
        let webauthn = match &fido2 {
            Some(w) => w,
            None => return Err(AuthnError::NoFlow),
        };

        // A session that is not this user's cannot finish a ceremony it did
        // not begin, and a refusal here leaves any state it holds in place.
        self.require_enrolment_context(user, session, AuthEventType::FactorSetup)
            .await?;

        // Take the state first so two parallel finishes cannot both consume
        // one challenge, and so a failed finish leaves nothing to replay.
        let state_json = session.take_custom(fido2_keys::REG_STATE).await;
        if self
            .is_ceremony_expired(session, fido2_keys::REG_STATE)
            .await
        {
            self.clear_ceremony_timestamp(session, fido2_keys::REG_STATE)
                .await;
            return Err(AuthnError::NoFlow);
        }
        self.clear_ceremony_timestamp(session, fido2_keys::REG_STATE)
            .await;
        let Some(state_json) = state_json else {
            return Err(AuthnError::NoFlow);
        };

        // The state names the ceremony that began it and the handle its
        // challenge carried; state an earlier release wrote does not read
        // and the ceremony begins again.
        let RegistrationInFlight {
            handle,
            state: reg_state,
        } = serde_json::from_value(state_json).map_err(|_| AuthnError::NoFlow)?;

        // The account may have been suspended or locked since the
        // ceremony began; begin refused it, so finish refuses it too, under
        // the finish's own kind beside its success row.
        let status = self.current_account_status(&user.id).await?;
        if !status.allows_login() {
            return Err(self
                .refuse_inactive_account(user, status, AuthEventType::FactorSetup, Some(session))
                .await);
        }
        self.require_begun_handle(user, session, handle).await?;

        let key = match webauthn.finish_registration(response, &reg_state) {
            Ok(key) => key,
            Err(e) => {
                tracing::warn!(ceremony = %reg_state.ceremony(), "FIDO2 registration refused: {e:?}");
                // A rejected attestation is a security-relevant event, and
                // the success and inactive-account paths both leave a row.
                self.emit_audit(
                    AuthEventBuilder::failure(AuthEventType::FactorSetup)
                        .attributed_to(&user.id, &user.tenant_id)
                        .with_factor(FactorKind::Fido2)
                        .with_session(session.session_key().await)
                        .with_error(AuthFailureReason::from("registration_rejected")),
                )
                .await?;
                return Err(AuthnError::NoFlow);
            }
        };

        let cred_id = key.cred_id().clone();
        let discoverable = key.passkey().is_some();

        // The session may have been ended since the request came in, and a
        // passkey signs in without it.
        self.require_registered(session, &user.id, "passkey registration")
            .await?;
        self.claim_credential_id(user, session, &cred_id).await?;

        // From the write on, the row that says so must follow whatever the
        // caller does: on a task of its own, which this future waits for.
        let passkey = crate::authn::factor::Fido2Credential::new(
            key,
            credential_name,
            self.inner.clock.now(),
        );
        let made = Registered {
            user: user.clone(),
            by: session.session_key().await,
            session: session.clone(),
            fido2: (**webauthn).clone(),
            id: cred_id,
        };
        let service = self.clone();
        let storing = run_to_end("a passkey registration", async move {
            service.store_passkey(made, passkey).await
        });
        storing.await??;

        if discoverable {
            self.warn_if_no_method_begins_with_passkey(user).await;
        }
        Ok(())
    }

    /// Store the passkey a registration ended with and do what follows
    /// ([`passkey_stored`](Self::passkey_stored)), also for a store that
    /// answers too late for the caller.
    async fn store_passkey(
        &self,
        made: Registered,
        passkey: crate::authn::factor::Fido2Credential,
    ) -> Result<(), AuthnError<I::Error>> {
        let storing = {
            let (service, id) = (self.clone(), made.id.clone());
            let user_scope = AuthnScope::User {
                tenant_id: made.user.tenant_id,
                user_id: made.user.id,
            };
            // Read-modify-write under compare-and-swap: a failed read aborts
            // (never saves just the new passkey over the existing ones), and a
            // concurrent registration or deletion is merged rather than lost.
            async move {
                service
                    .update_fido2_credentials(&user_scope, |credentials| {
                        if credentials.iter().any(|c| *c.cred_id() == id) {
                            return None;
                        }
                        credentials.push(passkey.clone());
                        Some(())
                    })
                    .await
            }
        };
        let (service, late) = (self.clone(), made.clone());
        let late = move |added: Result<Option<()>, AuthnError<I::Error>>| async move {
            let done = match added {
                Ok(Some(())) => service.passkey_stored_late(&late).await,
                Ok(None) => Ok(()),
                Err(error) => Err(claim_kept_after_failed_write(&late.user, error)),
            };
            if let Err(error) = done {
                tracing::error!(
                    user_id = %late.user.id,
                    %error,
                    "a passkey registration failed after its caller had been answered"
                );
            }
        };
        let added = write_in_time("the factor store", storing, late)
            .await?
            .map_err(|error| claim_kept_after_failed_write(&made.user, error))?;
        // `None` is a credential id that is already registered: nothing was
        // stored, so no device binding and no `FactorSetup` audit.
        if added.is_none() {
            return Err(AuthnError::NoFlow);
        }
        self.passkey_stored(&made).await
    }

    /// What follows a passkey the store answered for only once the caller had
    /// been answered without it. Whoever ended the session since could not know
    /// of the passkey, which signs in without it. So one whose session the
    /// registry no longer holds, or does not answer for, is removed again, and
    /// the registration recorded as failed.
    async fn passkey_stored_late(&self, made: &Registered) -> Result<(), AuthnError<I::Error>> {
        let asking = self.require_registered(&made.session, &made.user.id, "a passkey stored late");
        let held = answer_in_time("the session registry", asking).await;
        if held.and_then(|held| held).is_ok() {
            return self.passkey_stored(made).await;
        }
        let removal = Removal {
            user: made.user.clone(),
            by: made.by,
            id: made.id.clone(),
        };
        if let Err(error) = self.remove_passkey(removal, 0).await {
            tracing::error!(
                user_id = %made.user.id,
                %error,
                "a passkey stored late, whose session has ended, may still be stored"
            );
            return self.passkey_stored(made).await;
        }
        self.emit_audit(
            AuthEventBuilder::failure(AuthEventType::FactorSetup)
                .attributed_to(&made.user.id, &made.user.tenant_id)
                .with_factor(FactorKind::Fido2)
                .with_session(made.by)
                .with_error(AuthFailureReason::SessionNotRegistered),
        )
        .await
    }

    /// Tell the provider of the device a stored passkey was made on, and write
    /// its `FactorSetup` row.
    async fn passkey_stored(&self, made: &Registered) -> Result<(), AuthnError<I::Error>> {
        // Auto-invoke the device-binding hook. Adopters that wire the
        // `device` subsystem override `Fido2Provider::on_credential_used`
        // to record a `DeviceBinding::WebAuthn` row; the default impl is
        // a no-op so deployments without the subsystem are unaffected.
        // The hook is handed the device this request proved; a request that
        // proved none (no resolver, a device kept from an earlier request,
        // or the `device` feature off) skips the call.
        super::credential_used(&made.fido2, &made.id, &made.session).await;

        self.emit_audit(
            AuthEventBuilder::success(AuthEventType::FactorSetup)
                .attributed_to(&made.user.id, &made.user.tenant_id)
                .with_factor(FactorKind::Fido2)
                .with_session(made.by),
        )
        .await
    }

    /// Say at `warn` that the passkey just stored signs `user` in at no
    /// passwordless login, when none of their methods begins with one. The
    /// credential is stored and audited by now, so a failed read is logged
    /// and does not fail the registration.
    async fn warn_if_no_method_begins_with_passkey(&self, user: &crate::authn::types::User) {
        match self
            .inner
            .factors
            .available_methods(&user.id, &user.tenant_id)
            .await
        {
            Ok(methods) if methods.iter().any(super::begins_with_passkey) => {}
            Ok(_) => tracing::warn!(
                tenant_id = %user.tenant_id,
                user_id = %user.id,
                "passkey registered, but none of the user's methods begins with a passkey: \
                 every passwordless login with it is refused until the user has a method \
                 whose first step accepts FactorKind::Fido2"
            ),
            Err(error) => tracing::warn!(
                tenant_id = %user.tenant_id,
                user_id = %user.id,
                %error,
                "passkey registered, but the user's methods could not be read: \
                 whether one of the user's methods begins with it is not known"
            ),
        }
    }

    /// The WebAuthn user handle `user` registers under, as the identity store
    /// holds it. A user with none gets one through
    /// [`IdentityAdmin::assign_webauthn_id`](crate::authn::store::IdentityAdmin::assign_webauthn_id),
    /// which keeps a handle another begin stored first. `user` is not read
    /// for it: the caller may hold the record from before a handle was
    /// stored, and a fresh handle would part the user's credentials.
    async fn webauthn_handle(
        &self,
        user: &crate::authn::types::User,
    ) -> Result<uuid::Uuid, AuthnError<I::Error>> {
        let identity = &self.inner.identity;
        let stored = identity
            .get_user_in_tenant(&user.id, &user.tenant_id)
            .await
            .map_err(AuthnError::Store)?
            .ok_or(AuthnError::NoFlow)?;
        if let Some(handle) = stored.webauthn_id {
            return Ok(handle);
        }
        let mut bytes = [0u8; 16];
        self.inner.rng.fill_bytes(&mut bytes);
        let minted = uuid::Uuid::from_bytes(bytes);
        let Some(held) = identity
            .assign_webauthn_id(&user.id, minted)
            .await
            .map_err(AuthnError::Store)?
        else {
            tracing::warn!(
                user_id = %user.id,
                "FIDO2 registration could not begin: the identity store holds no handle for the user"
            );
            return Err(AuthnError::NoFlow);
        };
        Ok(held)
    }

    /// Refuse a finish whose user no longer holds `handle`, the handle the
    /// begin put in the challenge, read from the identity store: the
    /// credential would name a handle the user's record does not. The
    /// refusal is [`AuthnError::NoFlow`] with a failed `FactorSetup` row
    /// naming `user_handle_mismatch`.
    async fn require_begun_handle(
        &self,
        user: &crate::authn::types::User,
        session: &AuthSession,
        handle: uuid::Uuid,
    ) -> Result<(), AuthnError<I::Error>> {
        let stored = self
            .inner
            .identity
            .get_user_in_tenant(&user.id, &user.tenant_id)
            .await
            .map_err(AuthnError::Store)?
            .and_then(|record| record.webauthn_id);
        if stored == Some(handle) {
            return Ok(());
        }
        tracing::warn!(
            user_id = %user.id,
            "FIDO2 registration refused: the user's handle is not the one its challenge carried"
        );
        self.emit_audit(
            AuthEventBuilder::failure(AuthEventType::FactorSetup)
                .attributed_to(&user.id, &user.tenant_id)
                .with_factor(FactorKind::Fido2)
                .with_session(session.session_key().await)
                .with_error(AuthFailureReason::UserHandleMismatch),
        )
        .await?;
        Err(AuthnError::NoFlow)
    }

    /// Claim `cred_id` for `user` through the store's atomic step (see
    /// [`FactorStore::claim_fido2_credential`]), so two accounts racing to
    /// register one id cannot both pass. A refused claim is
    /// [`AuthnError::NoFlow`] with a failed `FactorSetup` audit row whose
    /// reason is the claim's own answer and no second read: it names
    /// `credential_held_by_another_user` when the claim says another user of
    /// the tenant holds the id, and `credential_id_claim_refused` when it
    /// names nobody else (a store that keeps no passkeys refuses every
    /// claim). A failed claim is an error, never "nobody holds it".
    async fn claim_credential_id(
        &self,
        user: &crate::authn::types::User,
        session: &AuthSession,
        cred_id: &webauthn_rs::prelude::CredentialID,
    ) -> Result<(), AuthnError<I::Error>> {
        let factors = &self.inner.factors;
        let claim = factors
            .claim_fido2_credential(&user.tenant_id, &user.id, cred_id.as_slice())
            .await
            .map_err(AuthnError::Store)?;
        let reason = match claim {
            Fido2CredentialClaim::Claimed => return Ok(()),
            Fido2CredentialClaim::HeldBy(holder) if holder != user.id => {
                "credential_held_by_another_user"
            }
            Fido2CredentialClaim::HeldBy(_) => {
                // The contract answers `Claimed` to the holder's own claim.
                tracing::error!(
                    tenant_id = %user.tenant_id,
                    user_id = %user.id,
                    "the factor store answered a passkey credential-id claim as held by \
                     the claiming user, against its contract; the registration is refused"
                );
                "credential_id_claim_refused"
            }
            Fido2CredentialClaim::Refused => "credential_id_claim_refused",
        };
        self.emit_audit(
            AuthEventBuilder::failure(AuthEventType::FactorSetup)
                .attributed_to(&user.id, &user.tenant_id)
                .with_factor(FactorKind::Fido2)
                .with_session(session.session_key().await)
                .with_error(AuthFailureReason::from(reason)),
        )
        .await?;
        Err(AuthnError::NoFlow)
    }
}

/// What a registration begin keeps in the session for its finish: the
/// ceremony state, and the user handle its challenge carries, which the
/// state of `webauthn-rs` does not hold.
#[derive(serde::Serialize, serde::Deserialize)]
struct RegistrationInFlight {
    handle: uuid::Uuid,
    state: axess_factors::fido2::Fido2Registration,
}

/// A passkey a registration ended with: whose it is, the session it was made
/// in, by its key and as the request holds it, the provider that verified it,
/// and its credential id.
#[derive(Clone)]
struct Registered {
    user: crate::authn::types::User,
    by: crate::session::id::SessionKey,
    session: AuthSession,
    fido2: std::sync::Arc<dyn axess_factors::fido2::Fido2Provider>,
    id: webauthn_rs::prelude::CredentialID,
}

/// Log a registration whose credential write failed, and hand its error back.
///
/// The write's own error is returned and the claim is kept. A concurrent
/// registration by the same user may store this credential after any check
/// made here, and that credential depends on the claim, so giving it back
/// could leave it standing without one for another account to take. The id
/// stays held for this user, who can claim it again; no other account can
/// hold a credential id this user's authenticator produced. The line is at
/// `warn` with the error, so an operator can see why an id is held with no
/// passkey stored.
fn claim_kept_after_failed_write<E: std::fmt::Display>(
    user: &crate::authn::types::User,
    error: E,
) -> E {
    tracing::warn!(
        tenant_id = %user.tenant_id,
        user_id = %user.id,
        %error,
        "passkey registration failed to store the credential; its credential-id \
         claim is kept, so the id stays held by this user with no passkey stored"
    );
    error
}
