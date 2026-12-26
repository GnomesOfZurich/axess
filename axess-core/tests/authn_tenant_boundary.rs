#![cfg(feature = "testing")]
//! Tenant-boundary rails: `suspend_user_in_tenant`, `activate_user_in_tenant`,
//! and `begin_impersonation_in_tenant` must refuse cross-tenant targets with
//! `AuthnError::CrossTenant` and leave session state untouched on refusal.

use axess_core::testing::fixtures as common;

use axess_core::authn::Actor;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::{AuditContext, RequestAuthnService};
use axess_core::authn::{error::AuthnError, service::AuthnService, types::StatusDetail};
use axess_core::testing::AuthSessionTestExt;
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use common::{test_tenant, test_user_in_tenant, tid, uid};

fn make_service_with_user_in(
    user_id: &str,
    identifier: &str,
    tenant: &str,
) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    let clock = common::test_clock();
    let user = test_user_in_tenant(user_id, identifier, tenant);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user);
    AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

#[tokio::test]
async fn suspend_user_in_tenant_rejects_cross_tenant_target() {
    // User u1 lives in tenant t1. Caller asserts expected_tenant=t2.
    // Library MUST refuse with CrossTenant.
    let svc = make_service_with_user_in("u1", "alice", "t1");
    let detail = StatusDetail::administrative("test", common::start());
    let res = svc
        .suspend_user(Actor::System, &uid("u1"), &tid("t2"), detail)
        .await;
    assert!(matches!(res, Err(AuthnError::CrossTenant)));
}

#[tokio::test]
async fn suspend_user_in_tenant_accepts_matching_tenant() {
    let svc = make_service_with_user_in("u1", "alice", "t1");
    let detail = StatusDetail::administrative("test", common::start());
    let res = svc
        .suspend_user(Actor::System, &uid("u1"), &tid("t1"), detail)
        .await;
    assert!(res.is_ok(), "got {res:?}");
}

#[tokio::test]
async fn activate_user_in_tenant_rejects_cross_tenant_target() {
    let svc = make_service_with_user_in("u1", "alice", "t1");
    let res = svc
        .activate_user(Actor::System, &uid("u1"), &tid("t2"))
        .await;
    assert!(matches!(res, Err(AuthnError::CrossTenant)));
}

/// A refused action leaves one failed row, of the action that was tried and
/// naming who tried it, so a probe across the rail can be told from another.
#[tokio::test]
async fn each_refused_action_is_recorded_as_itself_and_names_its_actor() {
    for action in ["suspend", "activate", "delete"] {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user_in_tenant("u1", "alice", "t1"));
        let svc = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock.clone())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let (admin, target, other) = (uid("admin"), uid("u1"), tid("t2"));
        let actor = Actor::Admin(&admin);
        let (res, expected) = match action {
            "suspend" => {
                let detail = StatusDetail::administrative("test", common::start());
                (
                    svc.suspend_user(actor, &target, &other, detail).await,
                    AuthEventType::AccountSuspended,
                )
            }
            "activate" => (
                svc.activate_user(actor, &target, &other).await,
                AuthEventType::AccountActivated,
            ),
            _ => (
                svc.delete_user(actor, &target, &other).await,
                AuthEventType::AccountDeleted,
            ),
        };

        assert!(matches!(res, Err(AuthnError::CrossTenant)), "{action}");
        let rows = identity.events();
        assert_eq!(rows.len(), 1, "{action}: {rows:?}");
        assert_eq!(rows[0].event_type, expected, "{action}");
        assert_eq!(rows[0].event_status, AuthEventStatus::Failure);
        assert_eq!(rows[0].actor_id, Some(admin));
        assert_eq!(rows[0].tenant_id, Some(other));
        assert_eq!(
            rows[0].user_id, None,
            "the row does not vouch for the id that was named"
        );
        assert_eq!(
            rows[0].error.as_ref().map(|reason| reason.as_str()),
            Some("cross_tenant_admin_action")
        );
    }
}

#[tokio::test]
async fn begin_impersonation_in_tenant_rejects_cross_tenant() {
    let clock = common::test_clock();
    let admin = test_user_in_tenant("admin", "ops", "t1");
    let target = test_user_in_tenant("u2", "bob", "t2");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(admin.clone())
        .with_user(target.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    session
        .set_authenticated(admin.id, admin.tenant_id, common::start())
        .await;
    let res = svc.begin_impersonation(&admin, &target, &session).await;
    assert!(matches!(res, Err(AuthnError::CrossTenant)));
    // The session is still the admin's, not the target's.
    assert_eq!(session.user_id().await, Some(admin.id));
}

#[tokio::test]
async fn begin_impersonation_in_tenant_accepts_same_tenant() {
    let clock = common::test_clock();
    let admin = test_user_in_tenant("admin", "ops", "t1");
    let target = test_user_in_tenant("u2", "bob", "t1");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(admin.clone())
        .with_user(target.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    session
        .set_authenticated(admin.id, admin.tenant_id, common::start())
        .await;
    svc.begin_impersonation(&admin, &target, &session)
        .await
        .expect("same-tenant impersonation should succeed");
    assert!(session.is_authenticated().await);
    assert_eq!(session.user_id().await.as_ref(), Some(&target.id));
}
