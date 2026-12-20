//! The issuer a login is recorded under in the `sid` map and the subject
//! registry is the one a back-channel logout token for it names. When a
//! reload has taken a global provider out of the registry between the
//! callback and the completion, that is the `iss` of the ID token the
//! provider verified at the callback, not the provider's name.

use super::super::helpers::compute_claim_lock;
use crate::authn::service::AuthnService;
use crate::session::MemorySessionRegistry;
use crate::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::testing::MockClock;
use axess_factors::oauth::{OAuthClaims, types::keys as oauth_keys};

/// The issuer the provider was configured with and pinned the ID token's
/// `iss` to.
const ISSUER: &str = "https://idp.example.org";

/// A global provider's login completes after a reload took the provider
/// out of the registry (or renamed it): the records go under the verified
/// ID token's `iss`, where a logout token from that issuer finds them by
/// `sid` and by `sub`, and not under the provider's name.
#[tokio::test]
async fn a_login_whose_provider_a_reload_removed_is_recorded_under_its_verified_issuer() {
    let user = user_record_at("u1", "t1", MockClock::reference_time());
    let identity = MockIdentityStore::new()
        .with_tenant(tenant_record_at("t1", MockClock::reference_time()))
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_registry(MemorySessionRegistry::new())
        .with_clock(MockClock::at_reference())
        .build();
    let claims = OAuthClaims {
        provider: "corp".into(),
        subject: "external-sub".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some("sid-1".to_string()),
        id_token_hint: None,
        additional_claims: serde_json::json!({ "iss": ISSUER }),
        nonce: None,
        dpop_key: None,
    };
    let session = test_session();
    let lock = compute_claim_lock("corp", &claims.subject, &session).await;
    session
        .set_custom(oauth_keys::CLAIM_LOCK, serde_json::Value::String(lock))
        .await;
    svc.with_audit_context(crate::authn::RequestAudit::for_test(
        crate::authn::event::AuditContext::default(),
    ))
    .complete_oauth_login(&user, &claims, &session)
    .await
    .expect("login");

    let map = svc.sid_map();
    assert!(
        map.get(&(ISSUER.into(), "sid-1".into())).is_some(),
        "the login's sid mapping is not under the issuer a logout token names"
    );
    assert_eq!(
        map.subject_sessions(ISSUER, "external-sub").len(),
        1,
        "the login's subject record is not under the issuer a logout token names"
    );
    assert!(map.get(&("corp".into(), "sid-1".into())).is_none());
    assert!(map.subject_sessions("corp", "external-sub").is_empty());
}
