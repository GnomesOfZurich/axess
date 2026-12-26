//! An administrator who steps up while acting in a user's name is still that
//! administrator: the session names them, nothing is begun on it a second
//! time, and it can be ended as an impersonation.

use std::sync::Arc;

use axess_core::authn::error::AuthnError;
use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::factor::FactorKind;
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::fixtures as common;

use crate::fixture::{impersonate, refusals, rig_on, rows, signed_in};

#[tokio::test]
async fn a_step_up_of_an_impersonated_session_still_names_the_administrator() {
    let clock = common::test_clock();
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let held = registry.clone();
    let r = rig_on(&clock, |builder| builder.with_registry(held));
    let session = impersonate(&r, signed_in(&r, &registry).await).await;
    let since = session.impersonation().await;
    r.svc
        .begin_step_up(&session, vec![FactorKind::Password])
        .await
        .expect("the step-up opens");
    assert!(!session.is_authenticated().await);

    assert_eq!(session.impersonator().await, Some(r.admin.id));
    assert_eq!(session.impersonation().await, since);
    let again = r.svc.begin_impersonation(&r.admin, &r.target, &session);
    let again = again.await;
    assert!(matches!(again, Err(AuthnError::Impersonated)), "{again:?}");
    assert_eq!(refusals(&r.identity, "nested_impersonation").len(), 1);

    r.svc.end_impersonation(&session).await.expect("it ends");

    assert_eq!(session.impersonator().await, None);
    let ended = rows(&r.identity, AuthEventType::LogoutAttempt);
    let [ended] = &ended[..] else {
        panic!("one row says that it ended: {ended:?}");
    };
    assert_eq!(ended.event_status, AuthEventStatus::Success);
    assert_eq!(ended.actor_id, Some(r.admin.id));
    assert_eq!(ended.user_id, Some(r.target.id));
    for user in [&r.admin.id, &r.target.id] {
        let left = registry.active_sessions(user).await.unwrap();
        assert!(left.is_empty(), "{left:?}");
    }
}
