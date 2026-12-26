//! The administrator's session, taken for the impersonation that begins on it.

use crate::authn::ids::UserId;
use crate::authn::service::RequestAuthnService;
use crate::authn::{
    error::AuthnError,
    event::AuthFailureReason,
    store::{FactorStore, IdentityStore},
    types::User,
};
use crate::session::extractor::AuthSession;
use crate::session::layer::handle::SettledBy;

impl<I, F> RequestAuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Take the administrator's session: of two requests that begin an
    /// impersonation on it, one does. The registry is asked first whether the
    /// administrator is still signed in: a session layer with a registry asked
    /// as the request came in, one without never did, and what the
    /// impersonation registers is new, and would stand for an administrator
    /// whose sessions were ended since.
    pub(super) async fn claim_administrators_session(
        &self,
        admin: &UserId,
        target: &User,
        session: &AuthSession,
    ) -> Result<(), AuthnError<I::Error>> {
        let mut taken = Ok(());
        if let Some(reg) = &self.inner.registry
            && session.settled_by().await != SettledBy::Service
        {
            let held = session.registered_key().await;
            taken = self.require_held(reg.as_ref(), admin, &held, session).await;
        }
        if taken.is_ok() {
            taken = self.claim_login(session, admin).await;
        }
        let Err(refused) = taken else {
            return Ok(());
        };
        let reason = AuthFailureReason::from("session_not_claimed");
        Err(self
            .refuse_impersonation(admin, Some(target), reason, refused)
            .await)
    }
}
