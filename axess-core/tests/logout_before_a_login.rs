#![cfg(feature = "testing")]
//! A logout is recorded for a person who was signed in. A session that only
//! began a login, or a signup, names somebody nobody has proved to be: its
//! logout leaves a guest, and no row that says that this person signed out.

use axess_core::authn::event::{AuthEvent, AuthEventType};
use axess_core::authn::factor::{FactorCredential, FactorKind, ZeroizedString};
use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::data::AuthState;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use common::{password_config, password_method, test_tenant, test_user, tid, uid, user_scope};

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

fn service() -> (Service, MockIdentityStore) {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(&uid("u1"), password_method());
    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (service, identity)
}

fn logouts(identity: &MockIdentityStore) -> Vec<AuthEvent> {
    let mut rows = identity.events();
    rows.retain(|row| row.event_type == AuthEventType::LogoutAttempt);
    rows
}

#[tokio::test]
async fn a_logout_of_a_login_that_did_not_finish_signs_nobody_out() {
    let (service, identity) = service();
    let session = test_session();
    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    let begun = session.session_key().await;

    service.logout(&session).await.unwrap();

    assert!(matches!(session.auth_state().await, AuthState::Guest));
    assert_ne!(session.session_key().await, begun, "the id is new");
    assert_eq!(logouts(&identity).len(), 0);
}

#[tokio::test]
async fn a_logout_of_a_signup_that_did_not_finish_signs_nobody_out() {
    let (service, identity) = service();
    let session = test_session();
    service
        .begin_signup(
            test_user("u2", "bob@example.com"),
            None,
            "default",
            &session,
        )
        .await
        .unwrap();

    service.logout(&session).await.unwrap();

    assert!(matches!(session.auth_state().await, AuthState::Guest));
    assert_eq!(logouts(&identity).len(), 0);
}

/// The control: the logout of a person who is signed in is recorded, also in
/// a step-up, which they are signed in all through.
#[tokio::test]
async fn a_logout_of_a_person_who_is_signed_in_is_recorded() {
    for step_up in [false, true] {
        let (service, identity) = service();
        let session = test_session();
        service
            .begin_login("alice", "default", &session)
            .await
            .unwrap();
        let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
        service.verify_factor(&password, &session).await.unwrap();
        assert!(session.is_authenticated().await);
        if step_up {
            service
                .begin_step_up(&session, vec![FactorKind::Password])
                .await
                .unwrap();
            assert!(!session.is_authenticated().await);
        }

        service.logout(&session).await.unwrap();

        let rows = logouts(&identity);
        assert_eq!(rows.len(), 1, "step-up {step_up}: {rows:?}");
        assert_eq!(rows[0].user_id, Some(uid("u1")));
        assert_eq!(rows[0].tenant_id, Some(tid("t1")));
    }
}
