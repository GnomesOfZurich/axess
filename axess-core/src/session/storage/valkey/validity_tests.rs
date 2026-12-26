//! What the registry's check of a session reads and writes on a live
//! Valkey, each at its bound: the user's last ending, the lifetime, and the
//! half of it after which a session in use is extended. And who is told
//! when a session is ended by a key it was moved away from.

use super::internal::{ENDED_AT_MEMBER, UserKeys, revocation_session_channel, user_keys};
use super::registry::ValkeySessionRegistry;
use super::registry_tests::{connect, live_url};
use crate::Admission;
use crate::authn::ids::UserId;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{MoveOutcome, RegisterOutcome, SessionRegistry};
use crate::testing::valkey_sweep;
use axess_clock::testing::{MockClock, Shift};
use axess_clock::{Clock, SignedDuration};
use axess_rng::SystemRng;
use fred::clients::SubscriberClient;
use fred::prelude::*;
use std::sync::Arc;
use std::time::Duration;

/// The lifetime of a session here.
const TTL: Duration = Duration::from_secs(60);

fn new_key() -> SessionKey {
    SessionKey::of(&SessionId::new(&SystemRng))
}

/// A registry under `prefix` that reads `clock`.
async fn registry(prefix: &str, clock: &MockClock) -> ValkeySessionRegistry {
    ValkeySessionRegistry::with_options(connect().await, prefix, TTL)
        .await
        .expect("a registry")
        .with_clock(Arc::new(clock.clone()))
}

/// The keys of `user` under `prefix`.
fn keys(prefix: &str, user: &UserId) -> UserKeys {
    user_keys(prefix, user).expect("one slot")
}

/// The time `session` was last seen, as the registry holds it.
async fn last_seen(client: &Client, keys: &UserKeys, session: &SessionKey) -> Option<f64> {
    client
        .zscore(&keys.registry, session.to_string())
        .await
        .expect("ZSCORE")
}

async fn registered(registry: &ValkeySessionRegistry, user: &UserId, session: &SessionKey) {
    let outcome = registry.register(user, session, Admission::immediate());
    assert_eq!(
        outcome.await.expect("a registration"),
        RegisterOutcome::Registered
    );
}

/// A session is valid only when it was admitted after the user's last
/// ending, to the millisecond: one admitted in the same millisecond is not.
/// A member with no time of admission is judged by when it was last seen.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_session_is_valid_only_when_admitted_after_the_last_ending() {
    let sweep = valkey_sweep::on_node("after_ending");
    let clock = MockClock::at_reference();
    let registry = registry(sweep.prefix(), &clock).await;
    let client = connect().await;
    let user = UserId::new(&SystemRng);
    let session = new_key();
    let keys = keys(sweep.prefix(), &user);
    registered(&registry, &user, &session).await;
    let admitted = clock.now().unix_millis() as f64;

    for admission_known in [true, false] {
        if !admission_known {
            let _: i64 = client
                .zrem(&keys.registered_at, session.to_string())
                .await
                .expect("ZREM");
        }
        for (ended, valid) in [
            (admitted - 1.0, true),
            (admitted, false),
            (admitted + 1.0, false),
        ] {
            let _: i64 = client
                .zadd(
                    &keys.ended_at,
                    None,
                    None,
                    false,
                    false,
                    (ended, ENDED_AT_MEMBER),
                )
                .await
                .expect("ZADD");
            assert_eq!(
                registry.is_valid(&user, &session).await.expect("is_valid"),
                valid,
                "ended {} ms after the admission, known: {admission_known}",
                ended - admitted
            );
        }
    }
}

/// The end of a session that stands from before its user's last ending, which
/// a delete that failed has left, ends none: it answers no key, as every
/// other answer holds that session for ended.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_session_from_before_the_last_ending_is_not_ended_again() {
    let sweep = valkey_sweep::on_node("ended_twice");
    let clock = MockClock::at_reference();
    let registry = registry(sweep.prefix(), &clock).await;
    let client = connect().await;
    let user = UserId::new(&SystemRng);
    let (left, live) = (new_key(), new_key());
    registered(&registry, &user, &left).await;
    let ended = (clock.now().unix_millis() as f64, ENDED_AT_MEMBER);
    let _: i64 = client
        .zadd(
            &keys(sweep.prefix(), &user).ended_at,
            None,
            None,
            false,
            false,
            ended,
        )
        .await
        .expect("ZADD");
    clock.advance_secs(1);
    registered(&registry, &user, &live).await;

    for (session, target) in [(left, None), (live, Some(live))] {
        let answer = registry.invalidate_session(&user, &session).await;
        assert_eq!(answer.expect("an ending"), target);
    }
}

/// The check of a session that lapsed takes it out of the registry. The
/// check of one that is live, or of one the registry does not hold, writes
/// nothing: it leaves the lapsed one where it is.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn only_the_check_of_a_lapsed_session_removes_it() {
    let sweep = valkey_sweep::on_node("lapsed");
    let clock = MockClock::at_reference();
    let registry = registry(sweep.prefix(), &clock).await;
    let client = connect().await;
    let user = UserId::new(&SystemRng);
    let (lapsed, live) = (new_key(), new_key());
    let keys = keys(sweep.prefix(), &user);
    registered(&registry, &user, &live).await;
    let _: i64 = client
        .zadd(
            &keys.registry,
            None,
            None,
            false,
            false,
            (
                clock.now().unix_millis() as f64 - (TTL + TTL / 8).as_millis() as f64,
                lapsed.to_string(),
            ),
        )
        .await
        .expect("ZADD");

    assert!(registry.is_valid(&user, &live).await.expect("live"));
    assert!(!registry.is_valid(&user, &new_key()).await.expect("unknown"));
    assert!(last_seen(&client, &keys, &lapsed).await.is_some());

    assert!(!registry.is_valid(&user, &lapsed).await.expect("lapsed"));
    assert!(last_seen(&client, &keys, &lapsed).await.is_none());
    assert!(last_seen(&client, &keys, &live).await.is_some());
}

/// A session in use is extended once an eighth of its lifetime has gone and
/// not a millisecond before, so a check writes at most eight times per
/// lifetime.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn a_session_in_use_is_extended_from_an_eighth_of_its_lifetime() {
    let sweep = valkey_sweep::on_node("eighth");
    let clock = MockClock::at_reference();
    let registry = registry(sweep.prefix(), &clock).await;
    let client = connect().await;
    let user = UserId::new(&SystemRng);
    let session = new_key();
    let keys = keys(sweep.prefix(), &user);
    registered(&registry, &user, &session).await;
    let start = clock.now();

    for (after_ms, seen_after_ms) in [(1, 0), (7_499, 0), (7_500, 7_500)] {
        clock.set(start.plus(SignedDuration::milliseconds(after_ms)));
        assert!(registry.is_valid(&user, &session).await.expect("is_valid"));
        let seen = last_seen(&client, &keys, &session).await;
        assert_eq!(
            seen,
            Some((start.unix_millis() + seen_after_ms) as f64),
            "a check {after_ms} ms after the registration"
        );
    }
}

/// An ending by a key the session was moved away from is told on the channel
/// of that key and on the channel of the key the session has now, whose
/// watchers know it by that one. An ending by the current key is told once.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn an_ending_is_told_once_on_the_channel_of_each_key_it_ends() {
    let sweep = valkey_sweep::on_node("told");
    let prefix = sweep.prefix();
    let clock = MockClock::at_reference();
    let registry = registry(prefix, &clock).await;
    let config = Config::from_url(&live_url()).expect("url");
    let listener = SubscriberClient::new(config, None, None, None);
    listener.init().await.expect("connect");
    let mut published = listener.message_rx();
    listener
        .psubscribe(format!("{prefix}:*"))
        .await
        .expect("PSUBSCRIBE");

    let user = UserId::new(&SystemRng);
    let (former, current, plain) = (new_key(), new_key(), new_key());
    registered(&registry, &user, &former).await;
    registered(&registry, &user, &plain).await;
    assert_eq!(
        registry
            .move_session(&user, &former, &current)
            .await
            .expect("a move"),
        MoveOutcome::Moved
    );
    for named in [&plain, &former] {
        registry
            .invalidate_session(&user, named)
            .await
            .expect("an ending");
    }
    // Messages of one connection arrive in order, so the marker is last.
    let marker = format!("{prefix}:marker");
    registry
        .client
        .publish::<(), _, _>(&marker, "1")
        .await
        .expect("PUBLISH");

    let mut told = Vec::new();
    loop {
        let message = tokio::time::timeout(Duration::from_secs(10), published.recv())
            .await
            .expect("the marker arrives")
            .expect("a message");
        if message.channel == marker.as_str() {
            break;
        }
        told.push(message.channel.to_string());
    }
    let _ = listener.quit().await;
    let channels =
        [plain, former, current].map(|key| revocation_session_channel(prefix, &key.to_string()));
    assert_eq!(told, channels);
}
