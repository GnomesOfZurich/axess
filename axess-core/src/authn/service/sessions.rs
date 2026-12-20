//! The session stack built from the authentication service: the registry
//! it revokes through, the sink it records endings in and the clock it
//! reads.

use super::AuthnService;
use super::session_validator::NoSessionRegistryError;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::Sessions;
use crate::session::SigningKey;
use crate::session::store::SessionStore;

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore + 'static,
    F: FactorStore<Error = I::Error> + 'static,
{
    /// The [`Sessions`] for this service: over `store`, signed with
    /// `signing_key`, and holding every session to this service's registry,
    /// so that a revocation the service makes (a suspension, a password
    /// reset, an administrator's kick, a log-out everywhere) ends the
    /// session on its next request. The sessions the stack ends by itself
    /// are recorded through
    /// [`session_end_audit`](Self::session_end_audit), and its age caps read
    /// the service's clock. The cookie and lifetime settings start at
    /// their defaults; the `with_*` setters of [`Sessions`] change them.
    ///
    /// # Errors
    ///
    /// [`NoSessionRegistryError`] for a service built without a registry:
    /// such a stack would honour no revocation. A deployment that keeps
    /// none says so with
    /// [`Sessions::without_registry_insecure`].
    pub fn sessions<St: SessionStore>(
        &self,
        store: St,
        signing_key: SigningKey,
    ) -> Result<Sessions<St>, NoSessionRegistryError> {
        let registry = self.inner.registry.clone().ok_or(NoSessionRegistryError)?;
        Ok(
            Sessions::new(store, signing_key, registry, self.session_end_audit())
                .with_shared_clock(self.inner.clock.clone()),
        )
    }
}
