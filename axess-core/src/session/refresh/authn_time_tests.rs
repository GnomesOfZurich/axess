//! A refreshed session carries the time of the original authentication, not
//! the time of the refresh.

use super::test_support::{fixture_tenant, fixture_user, test_config};
use super::*;
use crate::testing::{MemoryRefreshTokenStore, mock_random::MockRng};
use axess_clock::testing::Shift;

/// A fixed sign-in time, far from the real clock.
fn login_time() -> Timestamp {
    use axess_clock::Timestamp;
    Timestamp::from_utc(2031, 3, 1, 12, 0, 0).unwrap()
}

/// A store whose clock is the sign-in time, so row expiry does not depend on
/// when the test runs.
fn store_at_login() -> MemoryRefreshTokenStore {
    MemoryRefreshTokenStore::new().with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at(login_time()),
    ))
}

async fn issue_at_login(store: &MemoryRefreshTokenStore, rng: &MockRng) -> String {
    let (plaintext, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &test_config(),
        store,
        rng,
        login_time(),
    )
    .await
    .unwrap();
    plaintext
}

fn authn_time_of(session: &SessionData) -> Timestamp {
    match &session.auth_state {
        AuthState::Authenticated { authn_time, .. } => *authn_time,
        other => panic!("expected an authenticated session, got {other:?}"),
    }
}

#[tokio::test]
async fn refreshed_session_keeps_the_login_time_across_a_long_rotation_chain() {
    let store = store_at_login();
    let config = test_config();
    let rng = MockRng::new(7);
    let mut plaintext = issue_at_login(&store, &rng).await;

    // Refresh every ten days, three times: the chain is 29 days old at the end.
    let mut now = login_time();
    for _ in 0..3 {
        now = now.plus(
            SignedDuration::days(10)
                .checked_sub(SignedDuration::hours(8))
                .unwrap(),
        );
        let (session, next) = Refresh::any_tenant(&plaintext, |_| async { true })
            .without_device_check()
            .run(&store, &config, &rng, now)
            .await
            .unwrap();
        assert_eq!(
            authn_time_of(&session),
            login_time(),
            "a refresh is not a login: authn_time must stay at the original sign-in"
        );
        let (next_plaintext, next_record) = next.expect("rotation is on");
        assert_eq!(next_record.authn_time, Some(login_time()));
        assert!(next_record.issued_at > login_time());
        plaintext = next_plaintext;
    }
    assert!(now.since(login_time()) > SignedDuration::days(20));
}

/// A token of a sign-in dated ahead of the clock, which was set back since,
/// has spent an unknown part of the family's lifetime: past the minute by
/// which the clocks of two instances may differ it is refused as one past
/// that lifetime is. With no lifetime set nothing is asked.
#[tokio::test]
async fn a_token_dated_ahead_of_the_clock_is_past_the_lifetime_of_its_family() {
    let capped = test_config();
    let mut uncapped = test_config();
    uncapped.max_lifetime = None;
    let far = SignedDuration::milliseconds(60_001);
    for (what, config, ahead, refreshed) in [
        ("near", &capped, SignedDuration::minutes(1), true),
        ("far", &capped, far, false),
        ("far, no lifetime", &uncapped, far, true),
    ] {
        let store = store_at_login();
        let rng = MockRng::new(9);
        let plaintext = issue_at_login(&store, &rng).await;
        let answer = Refresh::any_tenant(&plaintext, |_| async { true })
            .without_device_check()
            .run(&store, config, &rng, login_time().minus(ahead))
            .await;
        match answer {
            Ok(_) => assert!(refreshed, "{what}: refreshed"),
            Err(RefreshError::Expired) => assert!(!refreshed, "{what}: refused"),
            Err(other) => panic!("{what}: {other}"),
        }
    }
}

#[tokio::test]
async fn a_row_without_authn_time_reads_as_its_issue_time() {
    let store = store_at_login();
    let config = test_config();
    let rng = MockRng::new(8);
    let plaintext = issue_at_login(&store, &rng).await;

    let (session, _) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(
            &store,
            &config,
            &rng,
            login_time().plus(SignedDuration::days(2)),
        )
        .await
        .unwrap();
    assert_eq!(authn_time_of(&session), login_time());
}

#[tokio::test]
async fn an_extreme_ttl_never_panics_issuance() {
    for extreme in axess_testing::durations::extreme_durations() {
        let ttl = extreme.value;
        if ttl.is_zero() {
            continue;
        }
        let config = RefreshTokenConfig {
            ttl,
            max_lifetime: None,
            ..test_config()
        };
        let issued = issue_refresh_token(
            IssueRequest {
                user_id: &fixture_user(),
                tenant_id: &fixture_tenant(),
                device_info: None,
                device_id: None,
                tenant_provider: None,
            },
            &config,
            &store_at_login(),
            &MockRng::new(3),
            login_time(),
        )
        .await;
        assert!(issued.is_ok(), "ttl of {}: {issued:?}", extreme.name);
    }
}
