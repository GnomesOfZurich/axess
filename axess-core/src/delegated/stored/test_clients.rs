//! The HTTP clients the tests of this module send with.
//!
//! A client is built only in a process that installed a rustls provider,
//! which is the application's to choose. These builders install the default
//! one first, as an application does at start, so a test passes in a process
//! of its own and not only after a test that installed it.

use super::{DelegatedCredentialStore, DelegatedProvider, StoredDelegationSession, grant_client};
use axess_factors::egress::EgressClient;
use axess_identity::{TenantId, UserId};
use std::sync::Arc;

/// A session over `store` with the default HTTP client.
pub(super) fn session<S: DelegatedCredentialStore>(
    provider: Arc<DelegatedProvider>,
    store: Arc<S>,
    tenant: TenantId,
    user: UserId,
) -> StoredDelegationSession<S> {
    crate::tls::install_default_provider().expect("the default provider is in force");
    StoredDelegationSession::new(provider, store, tenant, user).expect("the default client builds")
}

/// The client of a code exchange, with the default settings.
pub(super) fn exchange_client() -> EgressClient {
    crate::tls::install_default_provider().expect("the default provider is in force");
    grant_client(|settings| settings).expect("the default client builds")
}
