//! `AuthnService::drain_owed_ends` waits for the session ends the service's
//! OAuth logins still owe, so a graceful shutdown that calls it leaves none
//! undone.

use super::super::helpers::compute_claim_lock;
use crate::authn::service::AuthnService;
use crate::federation::sid_store::SidStore;
use crate::session::id::SessionKey;
use crate::session::store::SessionRegistry;
use crate::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use crate::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::testing::MockClock;
use axess_factors::oauth::{OAuthClaims, types::keys as oauth_keys};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

type Service = AuthnService<MockIdentityStore, MockFactorStore>;

/// How long the registry takes to end a session.
const END_TAKES: Duration = Duration::from_secs(30);

fn user() -> crate::authn::types::User {
    user_record_at("u1", "t1", MockClock::reference_time())
}

async fn login(svc: &Service, sid: &str) -> SessionKey {
    let claims = OAuthClaims {
        provider: "test".into(),
        subject: "external-sub".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some(sid.to_string()),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    };
    let session = test_session();
    let lock = compute_claim_lock("test", &claims.subject, &session).await;
    session
        .set_custom(oauth_keys::CLAIM_LOCK, serde_json::Value::String(lock))
        .await;
    svc.with_audit_context(crate::authn::RequestAudit::for_test(
        crate::authn::event::AuditContext::default(),
    ))
    .complete_oauth_login(&user(), &claims, &session)
    .await
    .expect("login");
    session.session_key().await
}

/// Under paused time: a login displaces S and is cancelled while the end of S
/// is in flight. A drain shorter than the end reports it still running; a
/// drain long enough returns once S has ended, with nothing left owed.
#[tokio::test(start_paused = true)]
async fn a_drained_shutdown_leaves_no_owed_end_undone() {
    let entered = Arc::new(Notify::new());
    let signal = entered.clone();
    let registry = RegistryDouble::new().before(move |call, _| {
        let signal = signal.clone();
        async move {
            if call.op() == RegistryOp::InvalidateSession {
                signal.notify_one();
                tokio::time::sleep(END_TAKES).await;
            }
            Step::Forward
        }
    });
    let identity = MockIdentityStore::new()
        .with_tenant(tenant_record_at("t1", MockClock::reference_time()))
        .with_user(user());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_registry(registry.clone())
        .with_clock(MockClock::at_reference())
        .build();
    assert_eq!(
        svc.drain_owed_ends(Duration::ZERO).await,
        0,
        "nothing is owed before any login"
    );

    let displaced = login(&svc, "sid-1").await;
    let second = svc.clone();
    let request = tokio::spawn(async move { login(&second, "sid-1").await });
    entered.notified().await;
    // The server stops: the request in flight is cancelled.
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());

    assert_eq!(
        svc.drain_owed_ends(END_TAKES / 3).await,
        1,
        "the end of S is still running"
    );
    assert_eq!(svc.drain_owed_ends(END_TAKES).await, 0);
    let user = user();
    assert!(
        !registry
            .inner()
            .is_valid(&user.id, &displaced)
            .await
            .unwrap(),
        "S ended before the drain returned"
    );
    let map = svc.sid_map();
    assert!(
        SidStore::owed_ends_before(&map, axess_clock::Timestamp::MAX, 16)
            .await
            .unwrap()
            .is_empty(),
        "the store still owes an end the drain saw done"
    );
}
