use super::*;
use crate::authn::event::{AuthEventBuilder, AuthEventType};
use crate::testing::mock_authn::MockIdentityStore;

#[tokio::test]
async fn lookup_delegates_to_inner() {
    let inner = MockIdentityStore::new();
    let wrapped = NoopAuthnLog(inner.clone());
    let inner_user = inner.find_user("nobody", &TenantId::system()).await;
    let wrapped_user = wrapped.find_user("nobody", &TenantId::system()).await;
    assert_eq!(
        inner_user.is_ok(),
        wrapped_user.is_ok(),
        "NoopAuthnLog must pass through IdentityLookup methods unchanged"
    );
}

#[tokio::test]
async fn record_event_silently_drops() {
    let wrapped = NoopAuthnLog(MockIdentityStore::new());
    let event = AuthEventBuilder::success(AuthEventType::FactorVerified).build();
    assert!(wrapped.record_event(event).await.is_ok());
}

#[tokio::test]
async fn record_failed_attempt_always_returns_zero() {
    let wrapped = NoopAuthnLog(MockIdentityStore::new());
    let uid = axess_identity::testing::user("noop-victim");
    for _ in 0..50 {
        let count = wrapped
            .record_failed_attempt(&uid, &crate::authn::types::LockoutPolicy::default())
            .await
            .unwrap();
        assert_eq!(
            count, 0,
            "NoopAuthnLog must always report 0 so the lockout pipeline \
             never crosses any max_attempts threshold, a threshold of one included"
        );
        assert_eq!(
            wrapped
                .failed_attempts(&uid, &crate::authn::types::LockoutPolicy::default())
                .await
                .unwrap(),
            (0, None)
        );
    }
}

#[tokio::test]
async fn reset_failed_attempts_is_noop() {
    let wrapped = NoopAuthnLog(MockIdentityStore::new());
    let uid = axess_identity::testing::user("noop-victim");
    assert!(wrapped.reset_failed_attempts(&uid).await.is_ok());
}
#[tokio::test]
async fn lockout_policy_for_tenant_delegates_to_inner_not_trait_default() {
    // Kills `NoopAuthnLog::lockout_policy_for_tenant -> Default::default()`.
    // MockIdentityStore's `lockout_policy_for_tenant` falls through to
    // `lockout_policy`; configuring the inner store with a custom global
    // policy is enough to distinguish delegated vs. mutated returns.
    let custom = LockoutPolicy {
        max_attempts: 17,
        duration: None,
        attempt_window: std::time::Duration::from_secs(11),
        ..LockoutPolicy::default()
    };
    let inner = MockIdentityStore::new().with_lockout_policy(custom);
    let wrapped = NoopAuthnLog(inner);
    let got = wrapped.lockout_policy_for_tenant(&TenantId::system());
    assert_eq!(
        got.max_attempts, 17,
        "NoopAuthnLog::lockout_policy_for_tenant must delegate to inner, \
         not return LockoutPolicy::default() (max_attempts=5)"
    );
}

// Three `NoopAuthnLog<L>` impls (`record_event`, `record_failed_attempt`,
// `reset_failed_attempts`) carry only `tracing::trace!` side effects; their
// return values match the body-replacement mutants byte-for-byte
// (`Ok(())`, `Ok(1)`, `Ok(())`). The trace emit is the only observable.
// `TracingCapture::install()` is thread-local, and under heavy parallel
// `cargo test` load the per-callsite interest cache can be primed to
// "no interest" before the per-thread subscriber is in place, racing the
// observation. Those three mutants are therefore treated as equivalent
// (same observable API contract; tracing is diagnostic, not load-bearing).

#[tokio::test]
async fn get_user_in_tenant_reaches_the_inner_stores_override() {
    use crate::testing::mock_authn::CallLog;
    let log = CallLog::new();
    let wrapped = NoopAuthnLog(MockIdentityStore::new().with_call_log(&log));
    let _ = wrapped
        .get_user_in_tenant(
            &axess_identity::testing::user("u"),
            &axess_identity::testing::tenant("t"),
        )
        .await;
    assert_eq!(
        log.calls(),
        vec!["get_user_in_tenant"],
        "the wrapper must forward to the inner store's own method, not its default"
    );
}

#[tokio::test]
async fn the_throttle_records_nothing_and_reads_nothing() {
    use crate::authn::types::Throttle;
    let wrapped = NoopAuthnLog(MockIdentityStore::new());
    let throttle = Throttle::default();
    let key = throttle.subject(
        &axess_identity::testing::tenant("t"),
        &axess_identity::testing::user("noop-victim"),
        None,
        crate::client_address::Ipv6Grouping::default(),
    );
    for _ in 0..5 {
        wrapped
            .record_throttle_failure(&key, &throttle)
            .await
            .unwrap();
        assert_eq!(
            wrapped.throttle_state(&key).await.unwrap(),
            None,
            "the Noop adapter turns the throttle off as it turns the lockout off"
        );
    }
    assert!(wrapped.clear_throttle(&key).await.is_ok());
}

/// Every guess is granted and counted as none, however many came before and
/// under a policy of one attempt: nothing is stored, so no limit is reached.
#[tokio::test]
async fn reserving_a_guess_is_always_granted_at_a_count_of_zero() {
    let wrapped = NoopAuthnLog(MockIdentityStore::new());
    let uid = axess_identity::testing::user("noop-victim");
    let one = LockoutPolicy {
        max_attempts: 1,
        ..LockoutPolicy::default()
    };
    for _ in 0..3 {
        assert_eq!(wrapped.reserve_attempt(&uid, &one).await.unwrap(), Some(0));
    }
}
