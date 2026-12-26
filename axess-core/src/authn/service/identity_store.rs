//! The way back to the identity store a service was built over.

use super::AuthnService;
use crate::authn::store::{FactorStore, IdentityStore};

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore,
{
    /// The identity store the service was built over.
    ///
    /// For what only that store has. A service built over
    /// [`AuditLogWithAnalytics`](crate::authn::audit::analytics::AuditLogWithAnalytics)
    /// owns the log, so its `flush`, `shutdown` and `dropped_events` are
    /// called here:
    ///
    /// ```
    /// use axess_core::authn::audit::analytics::{
    ///     AuditLogWithAnalytics, NoopAuthnAnalyticsSink, RichAuthnEvent,
    /// };
    /// use axess_core::authn::{AuthEvent, AuthnService};
    /// # #[cfg(not(feature = "testing"))]
    /// # fn main() {}
    /// # #[cfg(feature = "testing")]
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let store = axess_core::InMemoryBackend::new();
    ///
    /// let enrich = |event: AuthEvent| async { RichAuthnEvent::from_event(event) };
    /// let (log, worker) = AuditLogWithAnalytics::new(store.clone(), NoopAuthnAnalyticsSink, enrich);
    /// let drain = worker.spawn();
    /// let authn = AuthnService::builder(log, store).build();
    ///
    /// // Serve, and at the end:
    /// authn.identity_store().shutdown().await;
    /// drain.await?;
    /// assert_eq!(authn.identity_store().dropped_events(), 0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn identity_store(&self) -> &I {
        &self.inner.identity
    }
}
