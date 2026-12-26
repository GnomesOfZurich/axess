#![cfg(feature = "testing")]
//! A login that finishes while its user is being erased: the account still
//! reads as active until the store has deleted it, so the login registers a
//! session after the erasure ended the others. That one ends too, with the
//! refresh token issued on it.

use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use axess_clock::Clock as _;
use axess_core::Admission;
use axess_core::authn::service::{Actor, AuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::id::{SessionId, SessionKey};
use axess_core::session::refresh::{
    IssueRequest, Refresh, RefreshTokenConfig, issue_refresh_token,
};
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{CallLog, MockFactorStore, MockIdentityStore};
use axess_core::testing::{MemoryRefreshTokenStore, MockRng};
use common::{test_tenant, test_user, tid, uid};

/// The answer of a call of a store in memory, which waits for nothing: a hook
/// of a [`CallLog`] is no future.
fn at_once<T>(call: impl Future<Output = T>) -> T {
    match std::pin::pin!(call).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(answer) => answer,
        Poll::Pending => panic!("a store in memory answers at once"),
    }
}

#[tokio::test]
async fn a_login_that_registers_as_the_user_is_deleted_ends_with_the_others() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let refresh = MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone()));
    let log = CallLog::new();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_call_log(&log)
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_refresh_store(refresh.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let config = RefreshTokenConfig::default();
    let rng = MockRng::new(7);
    let beside = SessionKey::of(&SessionId::new(&rng));
    let issued: Arc<std::sync::Mutex<Option<String>>> = Arc::default();
    log.on("delete_user", {
        let (registry, refresh, issued) = (registry.clone(), refresh.clone(), issued.clone());
        let (config, clock) = (config.clone(), clock.clone());
        move || {
            clock.advance_secs(1);
            at_once(registry.register(&uid("u1"), &beside, Admission::immediate()))
                .expect("registered");
            let (token, _) = at_once(issue_refresh_token(
                IssueRequest {
                    user_id: &uid("u1"),
                    tenant_id: &tid("t1"),
                    device_info: None,
                    device_id: None,
                    tenant_provider: None,
                },
                &config,
                &refresh,
                &MockRng::new(8),
                clock.now(),
            ))
            .expect("issued");
            *issued.lock().unwrap() = Some(token);
        }
    });

    svc.delete_user(Actor::Admin(&uid("admin")), &uid("u1"), &tid("t1"))
        .await
        .expect("deleted");

    let token = issued.lock().unwrap().take().expect("the login ran beside");
    assert!(
        !registry.is_valid(&uid("u1"), &beside).await.unwrap(),
        "the session of an erased user ends"
    );
    assert!(
        Refresh::any_tenant(&token, |_| async { true })
            .without_device_check()
            .run(&refresh, &config, &rng, clock.now())
            .await
            .is_err(),
        "and so does its refresh token"
    );
}
