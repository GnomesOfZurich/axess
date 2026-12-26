//! How long a login may wait between its callback and its completion: no
//! longer than a logout in between is still on record.

use super::claim_lock::{Finished, leave};
use crate::authn::error::AuthnError;
use crate::authn::factor::FederatedProvider;
use crate::authn::service::AuthnService;

use crate::session::store::MemorySessionRegistry;
use crate::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::{SignedDuration, testing::MockClock};
use axess_factors::oauth::OAuthClaims;

/// Complete a login whose callback arrived `age` before now.
async fn completes_after(age: SignedDuration) -> bool {
    let now = MockClock::reference_time();
    let user = user_record_at("u1", "t1", now);
    let svc = AuthnService::builder(
        MockIdentityStore::new()
            .with_tenant(tenant_record_at("t1", now))
            .with_user(user.clone()),
        MockFactorStore::new(),
    )
    .with_clock(MockClock::at_reference())
    .with_registry(MemorySessionRegistry::new())
    .build();
    let claims = OAuthClaims {
        provider: "idp".into(),
        subject: "external-sub".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some("sid-1".into()),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    };
    let finished = Finished {
        at: now.checked_sub(age).expect("in range"),
        issuer: Some("https://idp.example".into()),
        binding: None,
        kind: FederatedProvider::Custom("idp".into()),
    };
    let session = test_session();
    leave(&session, &claims.provider, &claims.subject, &finished).await;
    let completed = svc
        .with_audit_context(crate::authn::RequestAudit::for_test(
            crate::authn::event::AuditContext::default(),
        ))
        .complete_oauth_login(&user, &claims, &session)
        .await;
    assert_eq!(completed.is_ok(), session.is_authenticated().await);
    match completed {
        Ok(()) => true,
        Err(AuthnError::NoFlow) => false,
        Err(other) => panic!("{other:?}"),
    }
}

/// The provider's logout is on record for an hour, by the clock of the
/// instance that received it, which may be a minute off. A login that waited
/// longer cannot be asked after.
#[tokio::test]
async fn a_login_completes_only_while_a_logout_since_would_be_on_record() {
    let longest = SignedDuration::minutes(59);
    assert!(completes_after(SignedDuration::ZERO).await);
    assert!(completes_after(longest).await);
    assert!(!completes_after(SignedDuration::seconds(59 * 60 + 1)).await);
    assert!(!completes_after(SignedDuration::hours(24)).await);
}

/// A callback later than now has no age, and every logout noted until then
/// would read as one before it. The clocks of two instances may differ by a
/// little.
#[tokio::test]
async fn a_login_from_the_future_completes_only_within_the_clock_allowance() {
    assert!(completes_after(SignedDuration::minutes(-1)).await);
    assert!(!completes_after(SignedDuration::seconds(-61)).await);
}
