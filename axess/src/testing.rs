//! Identity test fixture builders (`tenant`, `user`, `device`, ...) plus
//! [`MockResolver`]. Re-exported from `axess-identity` under the `testing`
//! feature.

/// Runs a scenario once for each session store and registry call it
/// makes, with that call failing.
pub use axess_core::testing::faults;
/// Runs two requests at once in every order of their session store calls.
pub use axess_core::testing::orders;
/// Conformance checks for a session registry of your own: the one-step
/// move of a session, the key a session is under now, an ending by a
/// former key and the cut-off of a user's other sessions.
pub use axess_core::testing::registry_contract;
/// A session registry that records every call and takes a hook before
/// and after each.
pub use axess_core::testing::registry_double;
/// Conformance checks for a store of your own: a session store's
/// conditional write, a factor store's passkey credential-id claim.
pub use axess_core::testing::store_contract;
/// A session store that records every call and takes a hook before each.
pub use axess_core::testing::store_double;
#[cfg(feature = "memory")]
pub use axess_core::testing::test_sessions;
pub use axess_core::testing::{
    AuthSessionTestExt, Shift, TEST_SESSION_KEY_SEED, tenant_record_at, test_csrf, test_edge,
    test_key, test_session, test_signing_key, user_record_at,
};
pub use axess_core::{BreachCheckOutage, MockClock, MockFactorStore, MockIdentityStore, MockRng};
pub use axess_identity::testing::*;

/// An in-process SPIRE agent for tests of the `spire` client.
#[cfg(all(feature = "spire", unix))]
pub use axess_core::testing::spire_agent;

#[cfg(feature = "ldap")]
pub use axess_core::MockLdapProvider;
#[cfg(feature = "oauth")]
pub use axess_core::MockOAuthProvider;
#[cfg(feature = "authz")]
pub use axess_core::{MockEntityProvider, MockPolicyEvaluator};
/// Refuses every ceremony, so no passkey login completes with it; its own
/// documentation names what a test of one uses.
#[cfg(feature = "fido2")]
pub use axess_factors::fido2::MockFido2Provider;
