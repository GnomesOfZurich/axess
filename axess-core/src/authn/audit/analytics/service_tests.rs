//! The analytics log as the identity store of a service, which is where the
//! events of a login come from.

use super::tests::{RecordingSink, enrich};
use super::*;
use crate::authn::event::{AuditContext, RequestAudit};
use crate::authn::service::AuthnService;
use crate::authn::store::{IdentityAdmin as _, IdentityLookup, IdentityStore};
use crate::authn::types::{EntityState, StatusDetail};
use crate::testing::{MockClock, test_session};
use crate::{FactorOutcome, InMemoryBackend};

fn backend() -> InMemoryBackend {
    InMemoryBackend::new()
        .with_default_tenant("acme", "Acme Inc.")
        .with_user_password("alice", "acme", "Sample2+")
}

#[tokio::test]
async fn a_login_through_a_service_over_the_log_reaches_the_sink() {
    let (store, sink) = (backend(), RecordingSink::default());
    let (log, worker) = AuditLogWithAnalytics::new(store.clone(), sink.clone(), enrich);
    let drain = worker.spawn();

    let service = AuthnService::builder(log, store).build();
    let authn = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let outcome = authn
        .login_with_password("alice", "acme", "Sample2+", &test_session())
        .await
        .unwrap();
    assert!(matches!(outcome, FactorOutcome::Authenticated));

    // The worker ends with the last handle of the service, which owns the log.
    drop((authn, service));
    drain.await.unwrap();
    assert!(!sink.seen().is_empty(), "the login's events are analysed");
}

/// A service that lives on can still wait for its analytics, read how many
/// events were dropped, and end the worker.
#[tokio::test]
async fn a_services_analytics_are_flushed_counted_and_ended_through_the_service() {
    let (store, sink) = (backend(), RecordingSink::default());
    let (log, worker) = AuditLogWithAnalytics::new(store.clone(), sink.clone(), enrich);
    let drain = worker.spawn();
    let service = AuthnService::builder(log, store).build();
    let login = async || {
        let authn = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let session = test_session();
        let outcome = authn.login_with_password("alice", "acme", "Sample2+", &session);
        assert!(matches!(
            outcome.await.unwrap(),
            FactorOutcome::Authenticated
        ));
    };

    login().await;
    service.identity_store().flush().await.unwrap();
    let seen = sink.seen().len();
    assert!(seen > 0, "the flush waited for the login's events");
    assert_eq!(service.identity_store().dropped_events(), 0);

    // The worker ends while the service still holds the log.
    login().await;
    service.identity_store().shutdown().await;
    drain.await.unwrap();
    assert_eq!(sink.seen().len(), 2 * seen, "what was queued is handled");

    // The record of a later login is written; its analytics copy is counted.
    login().await;
    assert!(service.identity_store().dropped_events() > 0);
    assert!(service.identity_store().flush().await.is_err());
}

#[tokio::test]
async fn an_administrators_change_reaches_the_inner_store() {
    fn is_a_store<I: IdentityStore>(store: I) -> I {
        store
    }
    let store = backend();
    let (log, worker) = AuditLogWithAnalytics::new(store.clone(), NoopAuthnAnalyticsSink, enrich);
    drop(worker);
    let log = is_a_store(log);

    let tenant = log.default_tenant().await.unwrap();
    let alice = log.find_user("alice", &tenant.id).await.unwrap().unwrap();
    log.suspend_user(
        &alice.id,
        StatusDetail::administrative("left", MockClock::reference_time()),
    )
    .await
    .unwrap();
    let status = store.account_status(&alice.id).await.unwrap();
    assert_ne!(status, EntityState::Active);
}

#[tokio::test]
async fn a_reset_token_and_a_password_history_reach_the_inner_store() {
    use crate::authn::store::{IdentityPasswordHistory as _, IdentityPasswordReset as _};

    let store = backend();
    let (log, worker) = AuditLogWithAnalytics::new(store.clone(), NoopAuthnAnalyticsSink, enrich);
    drop(worker);
    let tenant = log.default_tenant().await.unwrap();
    let alice = log.find_user("alice", &tenant.id).await.unwrap().unwrap();

    let now = MockClock::reference_time();
    let ends = now
        .checked_add(axess_clock::SignedDuration::hours(1))
        .unwrap();
    let stored = log.store_reset_token(&alice.id, "digest", ends, now, 3);
    assert!(stored.await.unwrap());
    let known = store.check_reset_token(&alice.id, "digest", now);
    assert!(known.await.unwrap());
    let spent = log.verify_reset_token(&alice.id, "digest", now);
    assert!(spent.await.unwrap());
    let again = log.check_reset_token(&alice.id, "digest", now);
    assert!(!again.await.unwrap());

    log.record_password_hash(&alice.id, "hash").await.unwrap();
    let kept = store.password_history(&alice.id, 5).await.unwrap();
    assert_eq!(log.password_history(&alice.id, 5).await.unwrap(), kept);
    assert!(kept.contains(&"hash".to_owned()));
}
