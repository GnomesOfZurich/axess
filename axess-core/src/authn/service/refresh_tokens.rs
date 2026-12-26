//! Issuing a refresh token to the user a session is authenticated as.

use super::RequestAuthnService;
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType, AuthFailureReason},
    ids::{DeviceId, UserId},
    store::{FactorStore, IdentityStore},
};
use crate::session::Impersonation;
use crate::session::extractor::AuthSession;
use crate::session::refresh::{
    IssueRequest, RefreshError, RefreshToken, RefreshTokenConfig, RefreshTokenStore,
    issue_refresh_token_from_login,
};

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Issue a refresh token to the user `session` is authenticated as.
    ///
    /// The session-aware form of
    /// [`issue_refresh_token`](crate::session::refresh::issue_refresh_token):
    /// the user and tenant are the session's, not the caller's word, and the
    /// token is minted with the service's RNG and clock. Returns the
    /// plaintext (hand it to the client once) and the stored record.
    ///
    /// The token carries the time of the session's login
    /// ([`AuthSnapshot::signed_in_at`](crate::session::extractor::AuthSnapshot::signed_in_at)),
    /// not the time of issue and not a later step-up's: its family's
    /// lifetime ([`RefreshTokenConfig::max_lifetime`]) counts from the login,
    /// and a session rotated from it keeps that time, so neither holding a
    /// session nor stepping it up buys a longer life. A session that logged
    /// in longer ago than that lifetime is refused with
    /// [`AuthnError::NoFlow`]: it must log in again first.
    ///
    /// With a session registry attached, the registry must still hold the
    /// session once the token is written: a session ended while its request
    /// runs (a password reset, a suspension) is refused with
    /// [`AuthnError::NoFlow`], and the token just written is revoked, so a
    /// request in flight cannot carry the session past its end.
    ///
    /// A session that is not authenticated is refused with
    /// [`AuthnError::NoFlow`]. One an administrator is impersonating
    /// ([`ReadOnlySession::impersonator`](crate::session::ReadOnlySession::impersonator)) is refused with
    /// [`AuthnError::Impersonated`] and a failed `LoginAttempt` row with the
    /// reason `impersonated`, naming the administrator as actor: a refresh
    /// token is a credential of the user that would outlive the
    /// impersonation. A service built with
    /// [`with_impersonated_credential_changes_allowed`](crate::authn::service::AuthnServiceBuilder::with_impersonated_credential_changes_allowed)
    /// issues it, and the token then names no device, whatever `device_id`
    /// says: the browser of an impersonated session is the administrator's,
    /// and a token tied to it would hold the user's refreshes to the
    /// administrator's device and its key.
    ///
    /// # Errors
    ///
    /// `NoFlow` and `Impersonated` as above; [`AuthnError::Internal`] for a configuration that
    /// fails [`RefreshTokenConfig::validate`]; [`AuthnError::ExternalService`]
    /// when the store could not write the token or the registry could not be
    /// asked; `Store` when the refusal's
    /// audit row could not be written.
    pub async fn issue_refresh_token<S: RefreshTokenStore>(
        &self,
        session: &AuthSession,
        store: &S,
        config: &RefreshTokenConfig,
        device_info: Option<String>,
        device_id: Option<DeviceId>,
    ) -> Result<(String, RefreshToken), AuthnError<I::Error>> {
        session.require_checked().await?;
        // One read of the session: the user and the impersonation are
        // judged on the same state.
        let Some(snapshot) = session.snapshot().await else {
            return Err(AuthnError::NoFlow);
        };
        if let Some(Impersonation { admin, .. }) = snapshot.impersonation
            && !self.inner.impersonated_credential_changes
        {
            tracing::warn!(
                admin = %admin,
                user_id = %snapshot.user_id,
                "refresh token issuance refused: the session is an impersonation"
            );
            self.emit_audit(
                AuthEventBuilder::failure(AuthEventType::LoginAttempt)
                    .attributed_to(&snapshot.user_id, &snapshot.tenant_id)
                    .with_session(snapshot.session_key)
                    .with_actor(admin)
                    .with_error(AuthFailureReason::Impersonated),
            )
            .await?;
            return Err(AuthnError::Impersonated);
        }
        // The browser of an impersonated session is the administrator's: a
        // token of the user's names no device.
        let device_id = device_id.filter(|_| snapshot.impersonation.is_none());
        #[cfg(feature = "oauth")]
        let tenant_provider = self.tenant_provider_of(session, &snapshot).await;
        // Without the `oauth` feature no login records a tenant provider.
        #[cfg(not(feature = "oauth"))]
        let tenant_provider = None;
        let (plaintext, record) = issue_refresh_token_from_login(
            IssueRequest {
                user_id: &snapshot.user_id,
                tenant_id: &snapshot.tenant_id,
                device_info,
                device_id,
                tenant_provider,
            },
            config,
            store,
            &self.inner.rng,
            self.inner.clock.now(),
            snapshot.signed_in_at,
        )
        .await
        .map_err(|e| match e {
            // The session authenticated longer ago than a token family may
            // live: only a fresh authentication gets a token.
            RefreshError::Expired => AuthnError::NoFlow,
            RefreshError::InvalidConfig(why) => {
                AuthnError::Internal(format!("invalid refresh token configuration: {why}"))
            }
            RefreshError::Store(source) => {
                // The store's error goes to the log whole, its source chain
                // included; the caller gets the transient-failure variant.
                tracing::error!(
                    error = &source as &dyn std::error::Error,
                    "the refresh token store could not write the token"
                );
                AuthnError::ExternalService(format!("refresh token store: {source}"))
            }
            // Issuance checks the configuration and writes the token; no
            // other refusal can come back from it.
            other => AuthnError::Internal(format!("refresh token issuance failed: {other}")),
        })?;
        if let Err(refused) = self
            .require_registered(session, &snapshot.user_id, "refresh token issuance")
            .await
        {
            // Whoever ended the session revoked the user's tokens before or
            // after this one was written; this one goes either way.
            if let Err(e) = store.revoke_token(&record.id).await {
                tracing::error!(
                    error = &e as &dyn std::error::Error,
                    "a refresh token issued to a session that had ended could not be revoked; \
                     it was not handed out"
                );
            }
            return Err(refused);
        }
        Ok((plaintext, record))
    }

    /// The tenant provider the token is to carry
    /// ([`IssueRequest::tenant_provider`]): the one the session's login
    /// record names, when it is `snapshot`'s own tenant's; `None` without a
    /// record. A record that does not read, or that names another tenant
    /// than the session's, gives an empty name, so a session made of the
    /// token refuses every provider as this session does, rather than read
    /// a global provider of the login's name.
    #[cfg(feature = "oauth")]
    async fn tenant_provider_of(
        &self,
        session: &AuthSession,
        snapshot: &crate::session::extractor::AuthSnapshot,
    ) -> Option<String> {
        let record = session
            .get_custom(axess_factors::oauth::keys::LOGIN_TENANT)
            .await?;
        match crate::session::data::read_login_tenant(&record) {
            Some((tenant, provider)) if tenant == snapshot.tenant_id => Some(provider),
            _ => Some(String::new()),
        }
    }

    /// Refuse a session the registry no longer holds for `user_id`, with
    /// [`AuthnError::NoFlow`]; a service without a registry has nothing to
    /// ask. A session another request rotated meanwhile is still held.
    /// `asked` names what is refused, in the log.
    pub(super) async fn require_registered(
        &self,
        session: &AuthSession,
        user_id: &UserId,
        asked: &'static str,
    ) -> Result<(), AuthnError<I::Error>> {
        let Some(registry) = &self.inner.registry else {
            return Ok(());
        };
        let key = session.registered_key().await;
        match registry.current_key(user_id, &key).await {
            Ok(Some(_)) => Ok(()),
            Ok(None) => {
                tracing::warn!(
                    user_id = %user_id,
                    session_id = %key.prefix(),
                    asked,
                    "refused: the registry does not hold the session"
                );
                Err(AuthnError::NoFlow)
            }
            Err(e) => Err(AuthnError::ExternalService(format!(
                "session registry: {e}"
            ))),
        }
    }
}
