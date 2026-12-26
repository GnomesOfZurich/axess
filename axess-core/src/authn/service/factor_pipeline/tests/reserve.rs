//! `reserve_guess`: the counter's own refusal, which holds when a guess got
//! past the lockout check made before it.

use super::*;

/// A login begun before the account locked reaches the counter with the lock
/// already on. A session on no device the account has used is refused there,
/// not let through uncounted.
#[tokio::test]
async fn a_guess_that_meets_the_limit_at_the_counter_is_refused() {
    let (service, inspector) = build_service_with_user(user_with_status(EntityState::Active));
    let stranger = authenticating_session(vec![FactorKind::Password]).await;
    for expected in 1..=3 {
        let slot = service
            .reserve_guess(&uid("u1"), &tid("t1"), &FactorKind::Password, &stranger)
            .await
            .unwrap();
        assert!(
            matches!(slot, GuessSlot::Reserved(count) if count == expected),
            "guess {expected}: {slot:?}"
        );
    }

    let slot = service
        .reserve_guess(&uid("u1"), &tid("t1"), &FactorKind::Password, &stranger)
        .await
        .unwrap();

    assert!(
        matches!(slot, GuessSlot::Refused(FactorOutcome::Locked { .. })),
        "{slot:?}"
    );
    assert_eq!(inspector.failed_attempts_for("u1"), 3);
    let rows = inspector.events();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].event_status, AuthEventStatus::Locked);
    assert_eq!(rows[0].session_key, Some(stranger.session_key().await));
}

/// While the counter store does not answer, a policy that fails closed
/// refuses every guess: each leaves the row a locked account's leaves. A row
/// that cannot be written either is logged, and the answer stays the refusal,
/// so an outage of the counter alone answers as one of both.
#[tokio::test]
async fn a_guess_refused_for_a_counter_outage_leaves_a_row() {
    let (service, inspector) = build_service_with_user(user_with_status(EntityState::Active));
    let session = authenticating_session(vec![FactorKind::Password]).await;
    let guess = || async {
        service
            .reserve_guess(&uid("u1"), &tid("t1"), &FactorKind::Password, &session)
            .await
            .expect("an outage of the counter is no error")
    };
    inspector.arm_record_failed_attempt_failure();

    let slot = guess().await;

    assert!(
        matches!(slot, GuessSlot::Refused(FactorOutcome::Locked { .. })),
        "{slot:?}"
    );
    let rows = inspector.events();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].event_status, AuthEventStatus::Locked);
    assert_eq!(rows[0].factor_kind, Some(FactorKind::Password));
    assert_eq!(rows[0].session_key, Some(session.session_key().await));

    inspector.arm_record_event_failure();
    let slot = guess().await;
    assert!(
        matches!(slot, GuessSlot::Refused(FactorOutcome::Locked { .. })),
        "{slot:?}"
    );
}
