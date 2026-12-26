//! The end of an impersonation the administrator asked for.

use crate::authn::service::RequestAuthnService;
use crate::authn::{
    error::AuthnError,
    event::{AuthEventBuilder, AuthEventType},
    store::{FactorStore, IdentityStore},
};
use crate::session::extractor::AuthSession;

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// End an impersonation: the session and its registry entry are
    /// cleared and the id rotated, so nothing of the target's identity
    /// stays on the cookie. The admin signs in again.
    ///
    /// Returns [`AuthnError::NoFlow`] for a session that is not
    /// impersonating. Writes a logout audit row attributed to the target
    /// with the admin as actor.
    ///
    /// # Example
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::authn::{AuthnError, AuthnService};
    /// # use axess_core::authn::{AuditContext, RequestAudit};
    /// # use axess_core::testing::{
    /// #     AuthSessionTestExt, MockClock, MockFactorStore, MockIdentityStore, tenant_record_at,
    /// #     test_session, user_record_at,
    /// # };
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let (clock, start) = (MockClock::at_reference(), MockClock::reference_time());
    /// # let admin = user_record_at("admin", "acme", start);
    /// # let alice = user_record_at("alice", "acme", start);
    /// # let identity = MockIdentityStore::new()
    /// #     .with_clock(clock.clone())
    /// #     .with_tenant(tenant_record_at("acme", start))
    /// #     .with_user(admin.clone())
    /// #     .with_user(alice.clone());
    /// # let service = AuthnService::builder(identity, MockFactorStore::new())
    /// #     .with_clock(clock)
    /// #     .build()
    /// #     .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    /// # let session = test_session();
    /// # session.set_authenticated(admin.id, admin.tenant_id, start).await;
    ///
    /// service.begin_impersonation(&admin, &alice, &session).await?;
    /// service.end_impersonation(&session).await?;
    /// // Neither Alice nor the administrator is signed in any more.
    /// assert!(!session.is_authenticated().await);
    /// assert_eq!(session.impersonator().await, None);
    ///
    /// let again = service.end_impersonation(&session).await;
    /// assert!(matches!(again, Err(AuthnError::NoFlow)));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn end_impersonation(
        &self,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        if let Some(unended) = session.give_up_unverified().await {
            tracing::warn!(
                session = %unended.key.prefix(),
                "ending an impersonation: the session could not be checked, so it is not ended; \
                 its cookie is taken from the browser"
            );
            return Err(AuthnError::SessionNotEnded(unended));
        }
        let Some(actor) = session.impersonator().await else {
            let bound =
                session.user_id().await.is_none() && session.missing_key_proof().await.is_some();
            return Err(match bound {
                true => AuthnError::BoundSessionNotEnded,
                false => AuthnError::NoFlow,
            });
        };
        let target = session.signed_in_user().await;
        let tenant = session.signed_in_tenant().await;
        // The key the registry holds the session under, which a rotation
        // earlier in this request has not moved yet.
        let sid = session.registered_key().await;
        let impersonation = session.impersonation().await;
        // Before the registry is waited for, as `logout` does it.
        self.name_registry(session).await;
        session.clear().await;
        if let (Some(reg), Some(target)) = (&self.inner.registry, &target) {
            let anchor = impersonation.map(|imp| {
                let anchor = imp.registry_anchor(target);
                (imp.admin, anchor)
            });
            for entry in std::iter::once((*target, sid)).chain(anchor) {
                self.end_entry(reg.as_ref(), session, entry, "ending an impersonation")
                    .await;
            }
        }
        let mut builder = AuthEventBuilder::success(AuthEventType::LogoutAttempt)
            .maybe_attributed_to(target.as_ref(), tenant.as_ref())
            .with_actor(actor);
        builder = builder.with_session(sid);
        self.emit_audit(builder).await
    }
}
