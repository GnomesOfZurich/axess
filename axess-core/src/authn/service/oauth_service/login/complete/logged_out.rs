//! A logout from the provider that arrives between the callback of a login
//! and its completion: the claims are held for as long as the application
//! takes to resolve the user, and no session is on record for the token to
//! end.

use super::claim_lock::Finished;
use super::pending_ends::Displaced;
use crate::authn::error::AuthnError;
use crate::authn::service::AuthnService;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::federation::logout_note;
use crate::session::age::{MAX_AHEAD, is_within};

/// Longest `sid` a login is recorded under. A compromised provider can send
/// one of any length; 256 bytes is well above any realistic one.
pub(super) const MAX_OIDC_SID_BYTES: usize = 256;

/// The `sid` a login of `claims` is recorded under: the one the ID token
/// carried, `None` when it carried none or one too long to record.
pub(super) fn recorded_sid(claims: &axess_factors::oauth::OAuthClaims) -> Option<&str> {
    let sid = claims.oidc_sid.as_deref();
    sid.filter(|sid| sid.len() <= MAX_OIDC_SID_BYTES)
}

/// Longest time between the callback of a login and its completion: as long as
/// a logout in between is certain to be on record, less what the clocks of two
/// instances may differ by.
const LONGEST_WAIT: std::time::Duration = logout_note::RETENTION
    .unsigned_abs()
    .saturating_sub(MAX_AHEAD.unsigned_abs());

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Refuse a login that waited longer than [`LONGEST_WAIT`], or whose
    /// callback is later than now by more than the clocks of two instances
    /// may differ: nothing could tell whether the provider ended it since.
    pub(super) fn refuse_outwaited(
        &self,
        claims: &axess_factors::oauth::OAuthClaims,
        finished: &Finished,
    ) -> Result<(), AuthnError<I::Error>> {
        if is_within(finished.at, self.inner.clock.now(), LONGEST_WAIT) {
            return Ok(());
        }
        tracing::warn!(
            provider = %super::super::super::logged_provider_name(&claims.provider),
            callback_at = %finished.at,
            "OAuth completion refused; its callback is too long ago, or later than now, to \
             tell whether the provider sent a logout since"
        );
        Err(AuthnError::NoFlow)
    }

    /// Whether the provider ended the session `claims` vouch for since
    /// the callback that `finished` it: `None` when the login
    /// stands, else what its refusal does with the session it displaced.
    /// After a logout that session ends: it is another login of the `sid` the
    /// provider logged out. When the store could not be asked it is restored.
    ///
    /// The login's own records are written before this is called, and a logout is
    /// noted before its sessions are looked up, so a logout that runs beside
    /// the login is met by one of the two.
    ///
    /// Without a session registry no logout ends anything.
    pub(super) async fn logged_out_since_callback(
        &self,
        claims: &axess_factors::oauth::OAuthClaims,
        tenant: Option<&crate::authn::ids::TenantId>,
        finished: &Finished,
        issuer: &str,
    ) -> Option<Displaced> {
        self.inner.registry.as_ref()?;
        let sid = recorded_sid(claims);
        let store = self.inner.sid_store();
        let noted = store
            .logout_noted_after(issuer, sid, &claims.subject, tenant, finished.at)
            .await;
        match noted {
            Ok(false) => None,
            Ok(true) => {
                tracing::warn!(
                    provider = %super::super::super::logged_provider_name(&claims.provider),
                    "OAuth completion refused; the provider sent a logout for this login \
                     after its callback"
                );
                Some(Displaced::Ended)
            }
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "sid store: could not be asked for a logout since the callback; \
                     refusing the login"
                );
                Some(Displaced::Restored)
            }
        }
    }
}
