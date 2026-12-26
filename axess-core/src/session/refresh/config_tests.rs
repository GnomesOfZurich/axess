//! Configuration and cap guarantees of `issue_refresh_token`.

use super::test_support::{fixture_tenant, fixture_user, now, store, test_config};
use super::*;
use crate::testing::mock_random::MockRng;
use axess_clock::testing::Shift;
use std::sync::Arc;
use zeroize::Zeroizing;

fn request<'a>(user: &'a UserId, tenant: &'a TenantId) -> IssueRequest<'a> {
    IssueRequest {
        user_id: user,
        tenant_id: tenant,
        device_info: None,
        device_id: None,
        tenant_provider: None,
    }
}

/// An empty pepper is refused instead of silently hashing without a key, and
/// nothing is stored.
#[tokio::test]
async fn an_empty_pepper_is_refused_before_anything_is_stored() {
    let store = store();
    let config = RefreshTokenConfig {
        hash_pepper: Some(Zeroizing::new(Vec::new())),
        ..test_config()
    };
    let (user, tenant) = (fixture_user(), fixture_tenant());
    let issued = issue_refresh_token(
        request(&user, &tenant),
        &config,
        &store,
        &MockRng::new(1),
        now(),
    )
    .await;
    assert!(
        matches!(issued, Err(RefreshError::InvalidConfig(_))),
        "{issued:?}"
    );
    assert!(store.active_tokens(&user).await.unwrap().is_empty());

    let refreshed = Refresh::any_tenant("anything", |_| async { true })
        .without_device_check()
        .run(&store, &config, &MockRng::new(2), now())
        .await;
    assert!(matches!(refreshed, Err(RefreshError::InvalidConfig(_))));
    let checked = Refresh::any_tenant("anything", |_| async { true })
        .without_device_check()
        .run(&store, &config, &MockRng::new(3), now())
        .await;
    assert!(matches!(checked, Err(RefreshError::InvalidConfig(_))));
}

/// A cap of zero is refused up front: the existing tokens are not revoked
/// and no token is issued.
#[tokio::test]
async fn a_cap_of_zero_revokes_nothing_and_issues_nothing() {
    let store = store();
    let (user, tenant) = (fixture_user(), fixture_tenant());
    let rng = MockRng::new(4);
    let (_, kept) =
        issue_refresh_token(request(&user, &tenant), &test_config(), &store, &rng, now())
            .await
            .unwrap();

    let zero = RefreshTokenConfig {
        max_per_user: 0,
        ..test_config()
    };
    let refused = issue_refresh_token(request(&user, &tenant), &zero, &store, &rng, now()).await;
    assert!(
        matches!(refused, Err(RefreshError::InvalidConfig(_))),
        "{refused:?}"
    );

    let active = store.active_tokens(&user).await.unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].id, kept.id);
}

/// A ttl of no time issues tokens that are born expired. A lifetime cannot
/// run backwards, so no time at all is the one value to refuse.
#[test]
fn validate_refuses_a_ttl_of_no_time() {
    let none = RefreshTokenConfig {
        ttl: std::time::Duration::ZERO,
        ..RefreshTokenConfig::default()
    };
    assert_eq!(none.validate(), Err("ttl must be positive"));
    // The shortest lifetime there is passes.
    let shortest = RefreshTokenConfig {
        ttl: std::time::Duration::from_nanos(1),
        ..RefreshTokenConfig::default()
    };
    assert_eq!(shortest.validate(), Ok(()));
}

#[test]
fn validate_accepts_the_defaults_and_a_keyed_config() {
    assert_eq!(RefreshTokenConfig::default().validate(), Ok(()));
    let keyed = RefreshTokenConfig {
        hash_pepper: Some(Zeroizing::new(b"a pepper of thirty-two bytes....".to_vec())),
        ..RefreshTokenConfig::default()
    };
    assert_eq!(keyed.validate(), Ok(()));
}

/// Concurrent issues for one user end at the cap, not above it: the store
/// counts and evicts in the same step as the insert.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_issues_for_one_user_never_exceed_the_cap() {
    let config = test_config();
    for round in 0..20u64 {
        let store = Arc::new(store());
        let user = fixture_user();
        let tenant = fixture_tenant();
        let mut tasks = Vec::new();
        for n in 0..12u64 {
            let (store, user, tenant, config) = (store.clone(), user, tenant, config.clone());
            tasks.push(tokio::spawn(async move {
                let rng = MockRng::new(1000 * round + n);
                let at = now().plus(axess_clock::SignedDuration::milliseconds(
                    i64::try_from(n).unwrap(),
                ));
                issue_refresh_token(request(&user, &tenant), &config, &*store, &rng, at)
                    .await
                    .unwrap();
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let active = store.active_tokens(&user).await.unwrap();
        assert_eq!(
            active.len(),
            config.max_per_user,
            "round {round}: exactly the cap must remain active"
        );
    }
}

/// A refresh family ends 90 days after the authentication it descends from,
/// unless the cap is lifted.
#[test]
fn the_default_caps_a_family_at_ninety_days() {
    assert_eq!(
        RefreshTokenConfig::default().max_lifetime,
        Some(std::time::Duration::from_hours(90 * 24))
    );
}

/// A device string stored without a pepper is an unkeyed digest a reader of
/// the store can confirm a guess against; the config refuses it by name.
#[tokio::test]
async fn a_device_string_without_a_pepper_is_an_invalid_config() {
    let config = RefreshTokenConfig::default();
    assert!(config.hash_pepper.is_none());
    let result = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: Some("laptop".to_owned()),
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store(),
        &MockRng::new(3),
        now(),
    )
    .await;
    assert!(
        matches!(result, Err(RefreshError::InvalidConfig(_))),
        "got {result:?}"
    );
}

#[tokio::test]
async fn a_refresh_presenting_a_device_string_without_a_pepper_is_an_invalid_config() {
    let config = RefreshTokenConfig::default();
    let result = Refresh::any_tenant("any-token", |_| async { true })
        .device_info(Some("laptop"))
        .without_device_check()
        .run(&store(), &config, &MockRng::new(4), now())
        .await;
    assert!(
        matches!(result, Err(RefreshError::InvalidConfig(_))),
        "got {result:?}"
    );
}

#[tokio::test]
async fn allow_unkeyed_hashes_and_a_pepper_each_permit_a_device_string() {
    for config in [
        RefreshTokenConfig::default().allow_unkeyed_hashes(),
        RefreshTokenConfig {
            hash_pepper: Some(Zeroizing::new(b"a pepper of thirty-two bytes....".to_vec())),
            ..RefreshTokenConfig::default()
        },
    ] {
        issue_refresh_token(
            IssueRequest {
                user_id: &fixture_user(),
                tenant_id: &fixture_tenant(),
                device_info: Some("laptop".to_owned()),
                device_id: None,
                tenant_provider: None,
            },
            &config,
            &store(),
            &MockRng::new(3),
            now(),
        )
        .await
        .expect("issue");
    }
}

#[test]
fn with_max_lifetime_none_lifts_the_cap() {
    let config = RefreshTokenConfig::default().with_max_lifetime(None);
    assert_eq!(config.max_lifetime, None);
    assert_eq!(config.validate(), Ok(()));
}

/// A pepper shorter than the HMAC output is refused by name, the bound
/// itself passes, and a shorter previous pepper is still accepted so a
/// deployment can rotate away from one.
#[test]
fn a_short_pepper_is_refused_and_the_bound_passes() {
    let short = RefreshTokenConfig {
        hash_pepper: Some(Zeroizing::new(vec![
            7u8;
            RefreshTokenConfig::MIN_PEPPER_LEN - 1
        ])),
        ..RefreshTokenConfig::default()
    };
    let why = short.validate().expect_err("a short pepper is refused");
    assert!(why.contains("32 bytes"), "{why}");
    let at_bound = RefreshTokenConfig {
        hash_pepper: Some(Zeroizing::new(vec![
            7u8;
            RefreshTokenConfig::MIN_PEPPER_LEN
        ])),
        ..RefreshTokenConfig::default()
    };
    assert_eq!(at_bound.validate(), Ok(()));
    let rotating_away = RefreshTokenConfig {
        previous_hash_pepper: Some(PreviousPepper::keyed(b"short")),
        ..at_bound
    };
    assert_eq!(rotating_away.validate(), Ok(()));
}

/// A previous pepper equal to the current one is refused: it names no
/// rotation, and every miss would be looked up twice under the same key.
/// A previous pepper that differs in one byte, or in its length, passes.
#[test]
fn a_previous_pepper_equal_to_the_current_one_is_refused() {
    let pepper = vec![7u8; RefreshTokenConfig::MIN_PEPPER_LEN];
    let equal = RefreshTokenConfig {
        hash_pepper: Some(Zeroizing::new(pepper.clone())),
        previous_hash_pepper: Some(PreviousPepper::keyed(pepper.clone())),
        ..RefreshTokenConfig::default()
    };
    let why = equal
        .validate()
        .expect_err("an equal previous pepper is refused");
    assert!(why.contains("previous_hash_pepper"), "{why}");

    let mut other = pepper.clone();
    other[0] = 8;
    let rotating = RefreshTokenConfig {
        previous_hash_pepper: Some(PreviousPepper::keyed(other)),
        ..equal.clone()
    };
    assert_eq!(rotating.validate(), Ok(()));
    let longer = RefreshTokenConfig {
        previous_hash_pepper: Some(PreviousPepper::keyed([pepper.as_slice(), &[7]].concat())),
        ..equal
    };
    assert_eq!(
        longer.validate(),
        Ok(()),
        "a longer pepper is another pepper"
    );
}

/// A `max_lifetime` past the range a time can be carried by is refused by
/// name: it is no cap, and reading it as one hides a mistake.
#[test]
fn a_max_lifetime_past_the_time_range_is_refused() {
    let endless = RefreshTokenConfig::default().with_max_lifetime(Some(std::time::Duration::MAX));
    let why = endless
        .validate()
        .expect_err("a max_lifetime past the range is refused");
    assert!(why.contains("max_lifetime"), "{why}");
}

/// The end of a family whose lifetime runs past the last reading is the
/// last reading, not "no end": a lifetime that is set always ends.
#[test]
fn a_lifetime_end_past_the_range_saturates_at_the_last_reading() {
    let late = Timestamp::MAX.minus(SignedDuration::days(1));
    let config =
        RefreshTokenConfig::default().with_max_lifetime(Some(std::time::Duration::from_hours(48)));
    assert_eq!(config.lifetime_end(late), Some(Timestamp::MAX));
    let endless = RefreshTokenConfig::default().with_max_lifetime(Some(std::time::Duration::MAX));
    assert_eq!(endless.lifetime_end(now()), Some(Timestamp::MAX));
    // Within the range the end is the sum, and without a cap there is none.
    assert_eq!(
        config.lifetime_end(now()),
        Some(now().plus(SignedDuration::hours(48)))
    );
    assert_eq!(
        RefreshTokenConfig::default()
            .with_max_lifetime(None)
            .lifetime_end(now()),
        None
    );
}
