#![cfg(all(feature = "testing", feature = "memory"))]
//! A caller that goes away in the middle of a call: what the call has begun to
//! end is ended and on record, and a sign-out that waits for a registry has
//! already signed the person out.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axess_clock::Clock;
use axess_clock::testing::MockClock;
use axess_core::Admission;
use axess_core::authn::event::AuthEventType;
use axess_core::authn::service::{Actor, AuthnService, OtherSessionsError, RequestAuthnService};
use axess_core::authn::types::StatusDetail;
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::SessionKey;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::{AuthSessionTestExt, MemoryRefreshTokenStore, test_session};
use common::{test_clock, test_tenant, test_user, uid};
use tokio::sync::Notify;

type Service = RequestAuthnService<MockIdentityStore, MockFactorStore>;

struct World {
    clock: MockClock,
    service: Arc<Service>,
    identity: MockIdentityStore,
    registry: RegistryDouble,
    session: AuthSession,
    entered: Arc<Notify>,
    open: Arc<Notify>,
}

/// Alice signed in twice. The registry holds the call of `op` back that comes
/// after `before` others, until the test opens it.
async fn world(op: RegistryOp, before: usize) -> World {
    let clock = test_clock();
    let (entered, open) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (says, waits) = (entered.clone(), open.clone());
    let seen = Arc::new(AtomicUsize::new(0));
    let registry =
        RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
            .before(move |call, _| {
                let held = call.op() == op && seen.fetch_add(1, Ordering::SeqCst) == before;
                let (says, waits) = (says.clone(), waits.clone());
                async move {
                    if held {
                        says.notify_one();
                        waits.notified().await;
                    }
                    Step::Forward
                }
            });
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        .with_user(test_user("u2", "bob"));
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_refresh_store(MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone())))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let (session, other) = (test_session(), test_session());
    for session in [&session, &other] {
        session
            .set_authenticated(uid("u1"), test_tenant().id, clock.now())
            .await;
        let key = session.registered_key().await;
        registry
            .register(&uid("u1"), &key, Admission::immediate())
            .await
            .expect("the registry answers");
    }
    World {
        clock,
        service: Arc::new(service),
        identity,
        registry,
        session,
        entered,
        open,
    }
}

impl World {
    /// Drop the caller of `call` once the registry holds it back, and then let
    /// the registry answer.
    async fn left_midway<T: Send + 'static>(&self, call: impl Future<Output = T> + Send + 'static) {
        let caller = tokio::spawn(call);
        self.entered.notified().await;
        caller.abort();
        assert!(caller.await.is_err(), "the caller is gone");
        self.open.notify_one();
    }

    async fn held(&self) -> Vec<SessionKey> {
        let held = self.registry.inner().active_sessions(&uid("u1")).await;
        held.expect("the registry answers")
    }

    /// Whether `rows` rows of `event` are written, once the runtime has had
    /// time for whatever still runs.
    async fn recorded(&self, event: AuthEventType) -> usize {
        for _ in 0..1000 {
            tokio::task::yield_now().await;
        }
        let events = self.identity.events();
        events.iter().filter(|row| row.event_type == event).count()
    }
}

#[tokio::test]
async fn a_suspension_whose_caller_goes_away_ends_the_sessions() {
    let w = world(RegistryOp::InvalidateUser, 0).await;
    let service = w.service.clone();
    let now = w.clock.now();
    w.left_midway(async move {
        let detail = StatusDetail::administrative("unpaid", now);
        service
            .suspend_user_across_tenants(Actor::System, &uid("u1"), detail)
            .await
    })
    .await;

    assert_eq!(w.recorded(AuthEventType::AccountSuspended).await, 1);
    assert!(w.held().await.is_empty(), "suspended and signed in");
}

/// The registry is held back once the user is deleted: the ending before that
/// is the first.
#[tokio::test]
async fn an_erasure_whose_caller_goes_away_is_recorded() {
    let w = world(RegistryOp::InvalidateUser, 1).await;
    let service = w.service.clone();
    w.left_midway(async move {
        service
            .delete_user_across_tenants(Actor::System, &uid("u1"))
            .await
    })
    .await;

    assert_eq!(w.recorded(AuthEventType::AccountDeleted).await, 1);
}

#[tokio::test]
async fn a_cut_off_whose_caller_goes_away_is_made_and_recorded() {
    let w = world(RegistryOp::InvalidateOtherSessions, 0).await;
    let (service, keep) = (w.service.clone(), w.session.registered_key().await);
    w.left_midway(async move {
        service
            .invalidate_other_sessions(&uid("u1"), &keep, Actor::System)
            .await
            .is_ok()
    })
    .await;

    assert_eq!(w.recorded(AuthEventType::SessionInvalidated).await, 1);
    assert_eq!(w.held().await, vec![keep], "the other session has ended");
}

/// The task that makes a cut-off dies in it: the answer says neither that the
/// refresh tokens were revoked nor that a row was written.
#[tokio::test]
async fn a_cut_off_that_dies_midway_claims_nothing() {
    let clock = test_clock();
    let inner = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let registry = RegistryDouble::over(inner).before(|call, _| async move {
        assert_ne!(call.op(), RegistryOp::InvalidateOtherSessions);
        Step::Forward
    });
    let keep = test_session().registered_key().await;
    registry
        .register(&uid("u1"), &keep, Admission::immediate())
        .await
        .expect("the registry answers");
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let service = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .with_registry(registry)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let answer = service
        .invalidate_other_sessions(&uid("u1"), &keep, Actor::System)
        .await;
    let Err(OtherSessionsError::SessionsNotEnded {
        refresh_tokens: Some(_),
        audit: Some(_),
        ..
    }) = answer
    else {
        panic!("{answer:?}");
    };
}

/// A registry that does not answer, and a handler with a timeout of its own:
/// the person who signed out is signed out.
#[tokio::test(start_paused = true)]
async fn a_logout_does_not_wait_for_the_registry_to_sign_the_person_out() {
    let w = world(RegistryOp::InvalidateSession, 0).await;
    let waited = tokio::time::timeout(Duration::from_secs(1), w.service.logout(&w.session)).await;

    assert!(waited.is_err(), "the registry did not answer");
    assert!(!w.session.is_authenticated().await);
}

#[tokio::test(start_paused = true)]
async fn the_end_of_an_impersonation_does_not_wait_for_the_registry() {
    let w = world(RegistryOp::InvalidateSession, 1).await;
    let (alice, bob) = (test_user("u1", "alice"), test_user("u2", "bob"));
    w.service
        .begin_impersonation(&alice, &bob, &w.session)
        .await
        .expect("begun");
    // The beginning ended the administrator's own entry, the first such call.
    let ending = w.service.end_impersonation(&w.session);
    let waited = tokio::time::timeout(Duration::from_secs(1), ending).await;

    assert!(waited.is_err(), "the registry did not answer");
    assert_eq!(w.session.impersonator().await, None);
    assert!(!w.session.is_authenticated().await);
}
