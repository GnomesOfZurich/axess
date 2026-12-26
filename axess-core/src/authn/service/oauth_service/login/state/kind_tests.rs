//! The provider kind on the audit row of a login that failed.

use super::*;
use crate::authn::RequestAudit;
use crate::authn::event::AuditContext;
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::test_session;
use axess_clock::testing::MockClock;
use axess_factors::oauth::MockOAuthProvider;

/// A login whose ceremony another request of the session cleared meanwhile
/// names no registration any more. Its row records the name it was given and
/// not the kind of a global provider that happens to have that name.
#[tokio::test]
async fn a_failure_without_its_ceremony_takes_no_kind_from_the_global_provider() {
    let store = MockIdentityStore::new();
    let svc = AuthnService::builder(store.clone(), MockFactorStore::new())
        .with_clock(MockClock::at_reference())
        .with_oauth_provider_of_kind(MockOAuthProvider::new("idp"), FederatedProvider::Google)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    svc.record_oauth_failure(AuthFailureReason::TokenExchange, "idp", &test_session())
        .await
        .expect("recorded");

    let kinds: Vec<_> = store
        .events()
        .into_iter()
        .map(|row| row.factor_kind)
        .collect();
    let named = FactorKind::Federated(FederatedProvider::Custom("idp".into()));
    assert_eq!(kinds, [Some(named)]);
}
