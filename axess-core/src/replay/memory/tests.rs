#![cfg(test)]

use super::*;
use axess_clock::testing::MockClock;

fn store(clock: &MockClock) -> MemoryJtiReplayStore {
    MemoryJtiReplayStore::new().with_clock(Arc::new(clock.clone()))
}

const TTL: Duration = Duration::from_secs(30);

/// A `jti` is accepted once for its `ttl` on the store's clock: refused
/// one second before the end, accepted again at it.
#[tokio::test]
async fn a_jti_is_recorded_once_until_its_ttl_ends() {
    let clock = MockClock::at_reference();
    let store = store(&clock);
    assert!(store.records());
    assert!(store.check_and_record("s:", "a", TTL).await.is_ok());
    assert!(matches!(
        store.check_and_record("s:", "a", TTL).await,
        Err(JtiReplayError::AlreadyUsed(text)) if text.as_str() == "a jti this store already holds"
    ));
    assert!(store.check_and_record("s:", "b", TTL).await.is_ok());
    clock.advance_secs(29);
    assert!(matches!(
        store.check_and_record("s:", "a", TTL).await,
        Err(JtiReplayError::AlreadyUsed(_))
    ));
    clock.advance_secs(1);
    assert!(store.check_and_record("s:", "a", TTL).await.is_ok());
}

/// A record is the sender and the `jti` together: one `jti` from two
/// senders is two records.
#[tokio::test]
async fn one_jti_from_two_senders_is_two_records() {
    let clock = MockClock::at_reference();
    let store = store(&clock);
    assert!(store.check_and_record("a:", "j", TTL).await.is_ok());
    assert!(store.check_and_record("b:", "j", TTL).await.is_ok());
    assert!(matches!(
        store.check_and_record("a:", "j", TTL).await,
        Err(JtiReplayError::AlreadyUsed(_))
    ));
}

/// A full store drops what has expired to make room, and when nothing
/// has, it is a store that cannot answer: never a replay, and never a
/// live record forgotten.
#[tokio::test]
async fn a_full_store_refuses_as_a_fault_and_forgets_nothing_live() {
    let clock = MockClock::at_reference();
    let store = store(&clock).with_capacity(2).with_sender_capacity(2);
    assert!(store.check_and_record("s:", "a", TTL).await.is_ok());
    clock.advance_secs(10);
    assert!(store.check_and_record("t:", "b", TTL).await.is_ok());
    assert!(matches!(
        store.check_and_record("u:", "c", TTL).await,
        Err(JtiReplayError::Backend(_))
    ));
    assert!(matches!(
        store.check_and_record("s:", "a", TTL).await,
        Err(JtiReplayError::AlreadyUsed(_))
    ));
    // `a` expires; its place is taken and `b` is still held.
    clock.advance_secs(20);
    assert!(store.check_and_record("u:", "c", TTL).await.is_ok());
    assert!(matches!(
        store.check_and_record("t:", "b", TTL).await,
        Err(JtiReplayError::AlreadyUsed(_))
    ));
    assert_eq!(
        format!("{store:?}"),
        "MemoryJtiReplayStore { capacity: 2, sender_capacity: 2, .. }"
    );
}

/// One sender that fills its share is refused, as a store that cannot
/// answer, while another sender still records; the share is half the
/// capacity unless set, and at least one record.
#[tokio::test]
async fn one_sender_filling_its_share_leaves_another_able_to_record() {
    let clock = MockClock::at_reference();
    let store = store(&clock).with_capacity(16);
    for n in 0..8 {
        assert!(
            store
                .check_and_record("flood:", &n.to_string(), TTL)
                .await
                .is_ok(),
            "{n}"
        );
    }
    assert!(matches!(
        store.check_and_record("flood:", "8", TTL).await,
        Err(JtiReplayError::SenderFull)
    ));
    assert!(store.check_and_record("other:", "0", TTL).await.is_ok());
    // Its records expire, and the sender records again.
    clock.advance_secs(30);
    assert!(store.check_and_record("flood:", "8", TTL).await.is_ok());

    assert_eq!(
        format!("{:?}", MemoryJtiReplayStore::new()),
        format!(
            "MemoryJtiReplayStore {{ capacity: {DEFAULT_MEMORY_JTI_CAPACITY}, sender_capacity: {DEFAULT_MEMORY_JTI_SENDER_CAPACITY}, .. }}"
        )
    );
    assert_eq!(
        format!("{:?}", MemoryJtiReplayStore::new().with_capacity(3)),
        "MemoryJtiReplayStore { capacity: 3, sender_capacity: 1, .. }"
    );
    assert_eq!(
        format!(
            "{:?}",
            MemoryJtiReplayStore::new()
                .with_capacity(3)
                .with_sender_capacity(9)
        ),
        "MemoryJtiReplayStore { capacity: 3, sender_capacity: 3, .. }"
    );
}

/// A store built with `new` takes 262,144 live records from one sender, as
/// a JWT verifier of one issuer records every token under that issuer: a
/// verifier that sees one sender is not held to a small part of the store.
#[tokio::test]
async fn one_sender_alone_may_hold_262_144_live_records_by_default() {
    const ONE_ISSUERS_ROOM: usize = 262_144;
    let clock = MockClock::at_reference();
    let store = store(&clock);
    let sender = "23:https://idp.example.com";
    for n in 0..ONE_ISSUERS_ROOM {
        if let Err(refused) = store.check_and_record(sender, &n.to_string(), TTL).await {
            panic!("live record {n} of one sender refused: {refused:?}");
        }
    }
    assert_eq!(store.capacity_refusals(), 0);
    assert!(store.check_and_record("other:", "0", TTL).await.is_ok());
}

/// A sweep of a store that holds many live records and a few expired ones
/// visits the expired ones alone: its cost is what it drops, not what the
/// store holds.
#[tokio::test]
async fn a_full_stores_sweep_visits_only_expired_entries() {
    let clock = MockClock::at_reference();
    let store = store(&clock)
        .with_capacity(1_000)
        .with_sender_capacity(1_000);
    for n in 0..3 {
        let short = Duration::from_secs(5);
        assert!(
            store
                .check_and_record("s:", &format!("short-{n}"), short)
                .await
                .is_ok()
        );
    }
    for n in 0..997 {
        assert!(
            store
                .check_and_record("s:", &format!("long-{n}"), TTL)
                .await
                .is_ok()
        );
    }
    clock.advance_secs(5);
    let mut records = store.live.lock().unwrap();
    assert_eq!(records.sweep(clock.now()), 3);
    assert_eq!(records.sweep(clock.now()), 0);
    assert_eq!(records.len(), 997);
}

/// Each refusal for want of room is counted on the store, shared by its
/// clones; a replay and a record are not.
#[tokio::test]
async fn capacity_refusals_are_counted_on_the_store() {
    let clock = MockClock::at_reference();
    let store = store(&clock).with_capacity(2).with_sender_capacity(1);
    let clone = store.clone();
    assert_eq!(store.capacity_refusals(), 0);
    assert!(store.check_and_record("s:", "a", TTL).await.is_ok());
    assert!(store.check_and_record("s:", "a", TTL).await.is_err());
    assert_eq!(
        store.capacity_refusals(),
        0,
        "a replay is no refusal for room"
    );
    assert!(store.check_and_record("s:", "b", TTL).await.is_err());
    assert!(store.check_and_record("t:", "c", TTL).await.is_ok());
    assert!(clone.check_and_record("u:", "d", TTL).await.is_err());
    assert_eq!(store.capacity_refusals(), 2);
    assert_eq!(clone.capacity_refusals(), 2);
}

/// A window that does not fit a date is refused, not wrapped.
#[tokio::test]
async fn a_window_past_the_end_of_time_is_a_fault() {
    let clock = MockClock::at_reference();
    assert!(matches!(
        store(&clock)
            .check_and_record("s:", "a", Duration::MAX)
            .await,
        Err(JtiReplayError::Backend(_))
    ));
}

/// A record that expires gives its sender back one place, not its whole
/// share, and a sender whose last record expired is no longer counted.
#[tokio::test]
async fn an_expired_record_gives_its_sender_one_place_back() {
    let clock = MockClock::at_reference();
    // One sender's share is half the capacity: two records.
    let store = store(&clock).with_capacity(4);
    let short = Duration::from_secs(5);
    assert!(store.check_and_record("s:", "short", short).await.is_ok());
    assert!(store.check_and_record("s:", "long", TTL).await.is_ok());

    clock.advance_secs(5);
    assert!(store.check_and_record("s:", "next", TTL).await.is_ok());
    assert!(
        matches!(
            store.check_and_record("s:", "over", TTL).await,
            Err(JtiReplayError::SenderFull)
        ),
        "the sender holds its share again"
    );

    clock.advance_secs(30);
    let mut records = store.live.lock().unwrap();
    records.sweep(clock.now());
    assert!(
        records.per_sender.is_empty(),
        "a sender with no live record is still counted"
    );
}
