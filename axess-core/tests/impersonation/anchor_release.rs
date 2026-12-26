//! The administrator's anchor entry of an impersonation that does not stand:
//! a release that fails is reported even when the refusal row fails too, and
//! an impersonation dropped before it stands ends the entries it registered;
//! and that of one that stood goes with the session's row.

use axess_core::authn::service::Actor;
use axess_core::session::{SessionData, SessionKey};
use axess_core::testing::fixtures as common;
use axess_core::{MemorySessionRegistry, MemorySessionStore, SessionRegistry, SessionStore};

use axess_core::authn::error::AuthnError;
use axess_core::testing::registry_double::{RegistryCall, RegistryDouble, RegistryOp, Step};
use axess_testing::stall::Gate;
use common::test_user;

use super::fixture::*;

/// A registry that moves the administrator's entry to the anchor, refuses the
/// target's session, and cannot end anything: the shape of a registry that
/// went down between the two writes.
fn unreleasing_registry() -> RegistryDouble {
    RegistryDouble::new().before(move |call, _| async move {
        match call {
            RegistryCall::Register { .. }
            | RegistryCall::InvalidateUser { .. }
            | RegistryCall::InvalidateSession { .. } => Step::Fail("registry unreachable"),
            _ => Step::Forward,
        }
    })
}

/// When the anchor entry of a failed impersonation cannot be ended, the
/// caller is told so, by an error naming the anchor, not by the refusal
/// alone: the entry may still count against the administrator's sessions
/// and an operator has to end it.
#[tokio::test]
async fn a_failed_impersonation_whose_anchor_was_not_released_says_so() {
    let registry = unreleasing_registry();
    let r = rig_with(|b| b.with_registry(registry.clone()));
    let session = signed_in(&r, registry.inner()).await;

    let res = r
        .svc
        .begin_impersonation(&r.admin, &r.target, &session)
        .await;

    assert!(
        matches!(&res, Err(AuthnError::ExternalService(m)) if m.contains("anchor")),
        "the caller was not told the anchor is still registered: {res:?}"
    );
    assert_eq!(
        session.impersonator().await,
        None,
        "the session was cleared"
    );
}

/// When the registry refuses the registration, the anchor cannot be ended
/// and the refusal's own row cannot be written either, the caller is still
/// told the anchor may be registered: the audit failure is logged beside
/// it, not returned in its place.
#[tokio::test]
async fn an_unreleased_anchor_is_reported_when_the_refusal_row_fails_too() {
    let registry = unreleasing_registry();
    let r = rig_with(|b| b.with_registry(registry.clone()));
    let session = signed_in(&r, registry.inner()).await;
    r.identity.arm_record_event_failure();

    let res = r
        .svc
        .begin_impersonation(&r.admin, &r.target, &session)
        .await;

    assert!(
        matches!(&res, Err(AuthnError::ExternalService(m)) if m.contains("anchor")),
        "the anchor state is hidden behind the audit error: {res:?}"
    );
}

/// A registry that takes the administrator's anchor entry and then never
/// answers the target's registration, parked on `gate`.
fn stalling_registry(admin: axess_core::authn::UserId, gate: Gate) -> RegistryDouble {
    RegistryDouble::new().before(move |call, _| {
        let gate = gate.clone();
        async move {
            match call {
                RegistryCall::Register { user, .. } if user != admin => {
                    gate.wait().await;
                    Step::Hang
                }
                _ => Step::Forward,
            }
        }
    })
}

/// The entries `registry` was asked to take (`op` [`RegistryOp::Register`])
/// or to end ([`RegistryOp::InvalidateSession`]).
fn entries(
    registry: &RegistryDouble,
    op: RegistryOp,
) -> Vec<(axess_core::authn::UserId, SessionKey)> {
    registry
        .calls()
        .into_iter()
        .filter(|call| call.op() == op)
        .filter_map(|call| Some((*call.user(), *call.session()?)))
        .collect()
}

/// The entry `registry` was asked to move the administrator's own to.
fn anchor(registry: &RegistryDouble) -> Option<(axess_core::authn::UserId, SessionKey)> {
    registry.calls().into_iter().find_map(|call| match call {
        RegistryCall::MoveSession { user, new, .. } => Some((user, new)),
        _ => None,
    })
}

/// An impersonation whose future is dropped after the administrator's
/// anchor entry was registered (a client that hangs up, a timeout) ends
/// that entry and the target's session on a task of its own: nothing it
/// registered outlives the call that did not finish.
#[tokio::test]
async fn a_dropped_impersonation_ends_the_entries_it_registered() {
    let admin = test_user("admin", "ops").id;
    let gate = Gate::new();
    let registry = stalling_registry(admin, gate.clone());
    let r = rig_with(|b| b.with_registry(registry.clone()));
    let session = signed_in(&r, registry.inner()).await;

    let (svc, admin_user, target) = (r.svc.clone(), r.admin.clone(), r.target.clone());
    let call = session.clone();
    let handle =
        tokio::spawn(async move { svc.begin_impersonation(&admin_user, &target, &call).await });
    axess_testing::stall::abort_inside(&gate, handle).await;

    let mut taken = entries(&registry, RegistryOp::Register);
    taken.extend(anchor(&registry));
    assert_eq!(
        taken.len(),
        2,
        "the anchor and the target's session: {taken:?}"
    );
    let all_ended = axess_testing::stall::eventually(|| {
        let ended = entries(&registry, RegistryOp::InvalidateSession);
        let taken = taken.clone();
        async move { taken.iter().all(|t| ended.contains(t)) }
    })
    .await;
    assert!(
        all_ended,
        "an entry outlived the dropped impersonation: taken {:?}, ended {:?}",
        taken,
        entries(&registry, RegistryOp::InvalidateSession)
    );
}

/// A registry that moves the administrator's entry to the anchor, refuses the
/// target's session, and fails the first `failures` ends of the anchor: a
/// registry that came back after a short outage.
fn briefly_unreleasing_registry(
    admin: axess_core::authn::UserId,
    failures: usize,
) -> RegistryDouble {
    let anchor = std::sync::Arc::new(std::sync::Mutex::new(None::<SessionKey>));
    let failed = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    RegistryDouble::new().before(move |call, _| {
        let (anchor, failed) = (anchor.clone(), failed.clone());
        async move {
            match call {
                RegistryCall::MoveSession { user, new, .. } if user == admin => {
                    *anchor.lock().expect("unpoisoned") = Some(new);
                    Step::Forward
                }
                RegistryCall::Register { .. } => Step::Fail("registry unreachable"),
                RegistryCall::InvalidateSession { session, .. }
                    if *anchor.lock().expect("unpoisoned") == Some(session)
                        && failed.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < failures =>
                {
                    Step::Fail("registry unreachable")
                }
                _ => Step::Forward,
            }
        }
    })
}

/// An anchor entry whose release failed is released again in the
/// background once the registry answers: it does not wait for the
/// registry's lifetime or for an operator to end the administrator's
/// sessions.
#[tokio::test(start_paused = true)]
async fn a_failed_anchor_release_is_retried_until_the_registry_answers() {
    let admin = test_user("admin", "ops").id;
    let registry = briefly_unreleasing_registry(admin, 2);
    let r = rig_with(|b| b.with_registry(registry.clone()));
    let session = signed_in(&r, registry.inner()).await;

    let res = r
        .svc
        .begin_impersonation(&r.admin, &r.target, &session)
        .await;
    assert!(
        matches!(&res, Err(AuthnError::ExternalService(m)) if m.contains("anchor")),
        "the first release failed: {res:?}"
    );

    let (_, anchor) = anchor(&registry).expect("the administrator's entry was moved");
    let released = axess_testing::stall::eventually(|| {
        let registry = registry.clone();
        async move {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            !registry
                .inner()
                .is_valid(&admin, &anchor)
                .await
                .expect("an answer")
        }
    })
    .await;
    assert!(released, "the anchor entry stayed registered");
}

/// A kick that deletes the row of an impersonated session ends the entry it
/// stands on, under its administrator, with it: no request presents the session
/// again that would.
#[tokio::test]
async fn a_kick_of_an_impersonated_session_ends_the_entry_it_stands_on() {
    for one in [true, false] {
        let clock = common::test_clock();
        let shared = std::sync::Arc::new(clock.clone());
        let registry = MemorySessionRegistry::new().with_clock(shared.clone());
        let store = MemorySessionStore::new().with_clock(shared);
        let r = rig_on(&clock, |b| {
            b.with_registry(registry.clone())
                .with_session_store(store.clone())
        });
        let session = impersonate(&r, signed_in(&r, &registry).await).await;
        let held = registry.active_sessions(&r.target.id).await.unwrap();
        let [key] = held.as_slice() else {
            panic!("the target's session is registered: {held:?}");
        };
        let ttl = std::time::Duration::from_secs(60);
        let row = SessionData {
            auth_state: session.auth_state().await,
            ..SessionData::default()
        };
        store.save(key, &row, ttl).await.unwrap();
        assert_eq!(
            registry.active_sessions(&r.admin.id).await.unwrap().len(),
            1
        );

        let done = if one {
            r.svc
                .invalidate_session(&r.target.id, key, Actor::System)
                .await
        } else {
            r.svc
                .invalidate_user_sessions(&r.target.id, Actor::System)
                .await
        };
        done.expect("the session is ended");

        assert!(store.load(key).await.unwrap().is_none());
        let left = registry.active_sessions(&r.admin.id).await.unwrap();
        assert_eq!(left, [], "one session named: {one}");
    }
}
