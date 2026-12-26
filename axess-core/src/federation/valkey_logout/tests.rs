//! The Valkey `sid` store and replay log against a live server, ignored by
//! default: `VALKEY_URL=redis://127.0.0.1:6390 cargo test -p axess-core
//! --features testing,oauth,jwt-aws-lc,valkey -- --ignored valkey_logout`.
//! Each test removes what it wrote, also when it fails.

use super::*;
use crate::session::id::{SessionId, SessionKey};
use crate::testing::mock_random::MockRng;
use crate::testing::valkey_sweep::{KeySweep, Swept};
use axess_clock::testing::Shift;

/// A `sid` record stamps its insertion in whole microseconds since the
/// epoch, rounded down, and reads them back; a value it cannot hold reads as
/// the epoch.
#[test]
fn a_sid_record_stamps_microseconds() {
    let stamp = |text: &str| {
        let row = format!(r#"{{"admin":"01010101-0101-0101-0101-010101010101","since":"{text}"}}"#);
        serde_json::from_str::<crate::session::data::Impersonation>(&row)
            .expect("reads")
            .since
    };
    assert_eq!(
        micros(stamp("2026-01-01T00:00:00.123456789Z")),
        1_767_225_600_123_456
    );
    assert_eq!(micros(stamp("1969-12-31T23:59:59.9999995Z")), -1);
    assert_eq!(
        from_micros(1_767_225_600_123_456),
        stamp("2026-01-01T00:00:00.123456Z")
    );
    assert_eq!(from_micros(-1), stamp("1969-12-31T23:59:59.999999Z"));
    assert_eq!(from_micros(i64::MAX), stamp("1970-01-01T00:00:00Z"));
}

/// A subject record of a login with `sid`.
fn held(user: UserId, session: SessionKey, sid: Option<&str>) -> SubjectSession {
    let sid = sid.map(str::to_owned);
    SubjectSession { user, session, sid }
}

/// The value 0.21.0 wrote for a subject's session does not say which `sid`
/// the login carried, and reads as one that may have carried any.
#[test]
fn a_subject_value_without_a_sid_reads() {
    let value: SubjectValue = serde_json::from_str(r#"{"u":"a","t":null}"#).expect("reads");
    assert_eq!(value.sid, None);
}

/// A fresh prefix named by `tag`, whose keys are removed when the sweep is
/// dropped: at the end of the test that holds it, also when it fails.
fn sweep(tag: &str) -> KeySweep {
    crate::testing::valkey_sweep::on_node(&format!("logout_{tag}"))
}

pub(super) async fn client() -> Client {
    let url = std::env::var("VALKEY_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379".into());
    let client = Client::new(Config::from_url(&url).expect("url"), None, None, None);
    client.init().await.expect("connect");
    client
}

/// A store under a fresh prefix, held with the sweep of its keys.
async fn store(tag: &str) -> Swept<ValkeySidStore> {
    let sweep = sweep(tag);
    let store = ValkeySidStore::new(client().await)
        .with_prefix(sweep.prefix())
        .expect("a prefix with a tag");
    sweep.hold(store)
}

pub(super) const ISS: &str = "https://idp.example.com";

pub(super) fn key(sid: &str) -> SidKey {
    (ISS.to_string(), sid.to_string())
}

pub(super) fn ids() -> (UserId, UserId, SessionKey, SessionKey, TenantId, TenantId) {
    let rng = MockRng::new(41);
    (
        axess_identity::testing::user("alice"),
        axess_identity::testing::user("bob"),
        SessionKey::of(&SessionId::new(&rng)),
        SessionKey::of(&SessionId::new(&rng)),
        axess_identity::testing::tenant("acme"),
        axess_identity::testing::tenant("beta"),
    )
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_a_mapping_is_found_only_in_its_tenants_scope() {
    let s = store("scope").await;
    let (alice, _, sa, _, acme, beta) = ids();
    let at = axess_clock::testing::MockClock::reference_time();
    s.register_subject_session(ISS, "sub", None, Some(acme), alice, sa)
        .await
        .unwrap();
    assert!(
        s.insert_displacing(key("sid-a"), "sub", Some(acme), alice, sa, at)
            .await
            .unwrap()
            .is_none()
    );

    let found = s.get(&key("sid-a"), Some(&acme)).await.unwrap();
    assert_eq!(found.map(|e| (e.0, e.1)), Some((alice, sa)));
    assert!(s.get(&key("sid-a"), Some(&beta)).await.unwrap().is_none());
    assert!(s.get(&key("sid-a"), None).await.unwrap().is_some());
    let seen = |sid: &'static str, scope| {
        let s = &s;
        async move { s.look_up(&key(sid), Some(scope)).await.unwrap() }
    };
    assert!(matches!(seen("sid-a", &acme).await, SidLookup::Mapped(e) if e.1 == sa));
    assert_eq!(seen("sid-a", &beta).await, SidLookup::OutOfScope);
    assert_eq!(seen("sid-b", &beta).await, SidLookup::Unmapped);
    assert_eq!(
        s.subject_sessions(ISS, "sub", Some(&acme)).await.unwrap(),
        vec![held(alice, sa, None)]
    );
    assert!(
        s.subject_sessions(ISS, "sub", Some(&beta))
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_remove_if_session_removes_only_the_named_session() {
    let s = store("removeif").await;
    let (alice, bob, sa, sb, acme, _) = ids();
    let at = axess_clock::testing::MockClock::reference_time();
    s.register_subject_session(ISS, "sub-a", None, Some(acme), alice, sa)
        .await
        .unwrap();
    s.insert_displacing(key("x"), "sub-a", Some(acme), alice, sa, at)
        .await
        .unwrap();

    // Another session took the key meanwhile: the old one's removal is a no-op.
    let displaced = s
        .insert_displacing(key("x"), "sub-b", Some(acme), bob, sb, at)
        .await
        .unwrap()
        .expect("alice's mapping is displaced");
    assert_eq!((displaced.user, displaced.session), (alice, sa));
    assert!(s.remove_if_session(&key("x"), &sa).await.unwrap().is_none());
    assert!(s.get(&key("x"), None).await.unwrap().is_some());

    let removed = s.remove_if_session(&key("x"), &sb).await.unwrap();
    assert_eq!(removed.map(|e| e.1), Some(sb));
    assert!(s.get(&key("x"), None).await.unwrap().is_none());
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_remove_session_clears_mappings_and_the_subject_record() {
    let s = store("removesession").await;
    let (alice, _, sa, _, acme, _) = ids();
    let at = axess_clock::testing::MockClock::reference_time();
    s.register_subject_session(ISS, "sub", None, Some(acme), alice, sa)
        .await
        .unwrap();
    for sid in ["one", "two"] {
        s.insert_displacing(key(sid), "sub", Some(acme), alice, sa, at)
            .await
            .unwrap();
    }
    assert_eq!(s.remove_session(&sa).await.unwrap(), 2);
    assert!(s.get(&key("one"), None).await.unwrap().is_none());
    assert!(
        s.subject_sessions(ISS, "sub", None)
            .await
            .unwrap()
            .is_empty(),
        "the subject record went with the session"
    );
    assert!(!s.forget_subject_session(ISS, &alice, &sa).await.unwrap());
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_a_displaced_mapping_comes_back_only_while_its_key_is_vacant() {
    let s = store("restore").await;
    let (alice, bob, sa, sb, acme, _) = ids();
    let at = axess_clock::testing::MockClock::reference_time();
    s.register_subject_session(ISS, "sub-a", None, Some(acme), alice, sa)
        .await
        .unwrap();
    s.insert_displacing(key("x"), "sub-a", Some(acme), alice, sa, at)
        .await
        .unwrap();
    let displaced = s
        .insert_displacing(key("x"), "sub-b", Some(acme), bob, sb, at)
        .await
        .unwrap()
        .expect("displaced");

    assert_eq!(
        s.restore_if_vacant(key("x"), displaced.clone())
            .await
            .unwrap(),
        RestoreOutcome::Taken,
        "the key is taken"
    );
    s.remove_session(&sb).await.unwrap();
    assert_eq!(
        s.restore_if_vacant(key("x"), displaced.clone())
            .await
            .unwrap(),
        RestoreOutcome::Restored
    );
    assert_eq!(
        s.get(&key("x"), Some(&acme)).await.unwrap().map(|e| e.1),
        Some(sa)
    );

    s.remove_session(&sa).await.unwrap();
    assert_eq!(
        s.restore_if_vacant(key("x"), displaced).await.unwrap(),
        RestoreOutcome::Gone
    );
    assert_eq!(
        s.get(&key("x"), Some(&acme)).await.unwrap().map(|e| e.1),
        Some(sa),
        "the mapping of an ended session is back"
    );
    assert_eq!(
        s.subject_sessions(ISS, "sub-a", Some(&acme)).await.unwrap(),
        vec![],
        "which is no session of the subject again"
    );
}

#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_a_pair_is_new_then_in_flight_then_a_replay_until_forgotten() {
    let sweep = sweep("jti");
    let log = ValkeyReplayLog::new(client().await).with_prefix(sweep.prefix());
    let now = axess_clock::testing::MockClock::reference_time();
    assert_eq!(log.record(ISS, "j1", now).await.unwrap(), Recorded::New);
    assert_eq!(
        log.record(ISS, "j1", now).await.unwrap(),
        Recorded::InFlight
    );
    log.settle(ISS, "j1").await.unwrap();
    assert_eq!(log.record(ISS, "j1", now).await.unwrap(), Recorded::Replay);
    assert_eq!(
        log.record("https://other", "j1", now).await.unwrap(),
        Recorded::New,
        "another issuer's pair is another pair"
    );

    assert_eq!(log.record(ISS, "j2", now).await.unwrap(), Recorded::New);
    log.forget(ISS, "j2").await.unwrap();
    assert_eq!(log.record(ISS, "j2", now).await.unwrap(), Recorded::New);
}

/// A mapping that expires before its session leaves a session that a logout
/// token naming only the `sid` cannot end, and which is answered as one the
/// provider never opened. So by default both records of a login outlive every
/// session the default age cap allows.
#[test]
fn the_default_lifetimes_outlast_a_session_at_the_default_age_cap() {
    let session = crate::session::SessionConfig::default()
        .max_authenticated_age()
        .expect("sessions have an age cap by default");
    assert!(DEFAULT_SID_TTL > session, "{DEFAULT_SID_TTL:?}");
    assert!(DEFAULT_SUBJECT_TTL > session, "{DEFAULT_SUBJECT_TTL:?}");
}

/// The default lifetimes are the ones the constants' text states: a `sid`
/// mapping lives seven days and an hour, and a subject record thirty days.
#[test]
fn the_default_lifetimes_are_a_week_and_an_hour_and_thirty_days() {
    assert_eq!(DEFAULT_SID_TTL, Duration::from_secs(608_400));
    assert_eq!(DEFAULT_SUBJECT_TTL, Duration::from_secs(2_592_000));
}

/// A mapping keeps the instant it was inserted at, to the microsecond:
/// through a read, through a displacement, and through its restoration.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_a_mapping_keeps_the_instant_it_was_inserted_at() {
    let s = store("instant").await;
    let (alice, bob, sa, sb, acme, _) = ids();
    let at = axess_clock::testing::MockClock::reference_time()
        .plus(axess_clock::SignedDuration::microseconds(1_234_567));
    let later = at.plus(axess_clock::SignedDuration::seconds(9));
    s.register_subject_session(ISS, "sub-a", None, Some(acme), alice, sa)
        .await
        .unwrap();
    s.insert_displacing(key("x"), "sub-a", Some(acme), alice, sa, at)
        .await
        .unwrap();
    assert_eq!(s.get(&key("x"), None).await.unwrap().map(|e| e.2), Some(at));

    let displaced = s
        .insert_displacing(key("x"), "sub-b", Some(acme), bob, sb, later)
        .await
        .unwrap()
        .expect("displaced");
    assert_eq!(displaced.inserted_at, at);
    assert_eq!(
        s.get(&key("x"), None).await.unwrap().map(|e| e.2),
        Some(later)
    );

    s.remove_session(&sb).await.unwrap();
    assert_eq!(
        s.restore_if_vacant(key("x"), displaced).await.unwrap(),
        RestoreOutcome::Restored
    );
    assert_eq!(s.get(&key("x"), None).await.unwrap().map(|e| e.2), Some(at));
}

/// Subject records are kept per issuer and subject: a `sub` logout lists
/// that subject's sessions under that issuer, not another issuer's subject
/// of the same name and not another subject.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_subject_sessions_are_per_issuer_and_subject() {
    const OTHER: &str = "https://other.example.com";
    let s = store("subjects").await;
    let (alice, bob, sa, sb, acme, _) = ids();
    s.register_subject_session(ISS, "sub", None, Some(acme), alice, sa)
        .await
        .unwrap();
    s.register_subject_session(OTHER, "sub", None, Some(acme), bob, sb)
        .await
        .unwrap();

    assert_eq!(
        s.subject_sessions(ISS, "sub", None).await.unwrap(),
        vec![held(alice, sa, None)]
    );
    assert_eq!(
        s.subject_sessions(OTHER, "sub", None).await.unwrap(),
        vec![held(bob, sb, None)]
    );
    assert!(
        s.subject_sessions(ISS, "another-sub", None)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A session whose record has expired leaves its subject at a later login: a
/// subject that keeps signing in keeps its registry alive, and one entry for
/// each session it ever had would grow without end.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_an_expired_session_leaves_its_subject_at_a_later_login() {
    let s = store("expired").await;
    let (alice, _, first, second, acme, _) = ids();
    s.register_subject_session(ISS, "sub", None, Some(acme), alice, first)
        .await
        .unwrap();
    let _: i64 = s
        .client
        .del(s.session_record_key(&first))
        .await
        .expect("the record's time to live ran out");
    s.register_subject_session(ISS, "sub", None, Some(acme), alice, second)
        .await
        .unwrap();

    assert_eq!(
        s.subject_sessions(ISS, "sub", None).await.unwrap(),
        vec![held(alice, second, None)]
    );
}

/// The mapping keys in a session's index, sorted.
async fn indexed(s: &ValkeySidStore, session: &SessionKey) -> Vec<String> {
    let mut members: Vec<String> = s.client.smembers(s.sids_key(session)).await.unwrap();
    members.sort();
    members
}

/// A mapping that is displaced, or removed for its session, leaves that
/// session's index of mappings: the index holds only keys that still map to
/// the session.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_a_mapping_that_leaves_a_session_leaves_its_index() {
    let s = store("index").await;
    let (alice, bob, sa, sb, acme, _) = ids();
    let at = axess_clock::testing::MockClock::reference_time();
    let (x, y) = (s.sid_key(&key("x")), s.sid_key(&key("y")));
    for sid in ["x", "y"] {
        s.insert_displacing(key(sid), "sub-a", Some(acme), alice, sa, at)
            .await
            .unwrap();
    }
    assert_eq!(indexed(&s, &sa).await, vec![x.clone(), y.clone()]);

    s.insert_displacing(key("x"), "sub-b", Some(acme), bob, sb, at)
        .await
        .unwrap();
    assert_eq!(indexed(&s, &sa).await, vec![y], "the displaced key left");
    assert_eq!(indexed(&s, &sb).await, vec![x]);

    s.remove_if_session(&key("y"), &sa).await.unwrap();
    assert!(indexed(&s, &sa).await.is_empty(), "the removed key left");
}

/// A displaced session is owed an end from the instant of the mapping that
/// displaced it, until the end is settled or its mapping is put back; the
/// same session mapped again owes nothing.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_a_displaced_session_is_owed_an_end_until_settled_or_put_back() {
    let s = store("owed").await;
    let (alice, bob, sa, sb, acme, _) = ids();
    let at = axess_clock::testing::MockClock::reference_time();
    let later = at.plus(axess_clock::SignedDuration::seconds(9));
    let after = |t: Timestamp| t.plus(axess_clock::SignedDuration::microseconds(1));
    s.register_subject_session(ISS, "sub-a", None, Some(acme), alice, sa)
        .await
        .unwrap();
    for _ in 0..2 {
        s.insert_displacing(key("x"), "sub-a", Some(acme), alice, sa, at)
            .await
            .unwrap();
    }
    assert!(
        s.owed_ends_before(Timestamp::MAX, 8)
            .await
            .unwrap()
            .is_empty()
    );

    let displaced = s
        .insert_displacing(key("x"), "sub-b", Some(acme), bob, sb, later)
        .await
        .unwrap()
        .expect("displaced");
    assert!(
        s.owed_ends_before(later, 8).await.unwrap().is_empty(),
        "only ends owed since before the cutoff"
    );
    assert_eq!(
        s.owed_ends_before(after(later), 8).await.unwrap(),
        vec![(ISS.to_string(), alice, sa)]
    );
    assert!(s.settle_owed_end(&sa).await.unwrap());
    assert!(!s.settle_owed_end(&sa).await.unwrap(), "settled once");
    assert!(
        s.owed_ends_before(Timestamp::MAX, 8)
            .await
            .unwrap()
            .is_empty()
    );

    // Displaced again by B's mapping, then put back once B's goes.
    s.remove_session(&sb).await.unwrap();
    s.insert_displacing(key("x"), "sub-a", Some(acme), alice, sa, at)
        .await
        .unwrap();
    s.insert_displacing(key("x"), "sub-b", Some(acme), bob, sb, later)
        .await
        .unwrap();
    assert_eq!(
        s.owed_ends_before(Timestamp::MAX, 8).await.unwrap().len(),
        1
    );
    s.remove_session(&sb).await.unwrap();
    assert_eq!(
        s.restore_if_vacant(key("x"), displaced).await.unwrap(),
        RestoreOutcome::Restored
    );
    assert!(
        s.owed_ends_before(Timestamp::MAX, 8)
            .await
            .unwrap()
            .is_empty(),
        "a mapping put back owes nothing"
    );
}

/// A noted logout is found by the login it names, in its tenant's scope,
/// when it is later than the callback; an older delivery does not take the
/// place of a later one, and the note expires.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_a_note_names_the_login_it_interrupts() {
    let s = store("note").await;
    let (_, _, _, _, acme, beta) = ids();
    let callback = axess_clock::testing::MockClock::reference_time();
    let logout = callback.plus(axess_clock::SignedDuration::seconds(2));
    let asked = async |sid: Option<&str>, tenant: Option<&TenantId>| {
        s.logout_noted_after(ISS, sid, "sub", tenant, callback)
            .await
            .unwrap()
    };
    assert!(!asked(Some("s1"), Some(&acme)).await, "nothing is noted");

    s.note_logout(ISS, Some("s1"), Some("sub"), Some(&acme), logout)
        .await
        .unwrap();
    s.note_logout(ISS, Some("s1"), Some("sub"), Some(&acme), callback)
        .await
        .unwrap();
    assert!(asked(Some("s1"), Some(&acme)).await);
    assert!(asked(None, Some(&acme)).await, "a login without a sid");
    assert!(!asked(Some("s2"), Some(&acme)).await, "another session");
    assert!(!asked(Some("s1"), Some(&beta)).await, "another tenant");
    assert!(!asked(Some("s1"), None).await, "a global provider's login");
    assert!(
        !s.logout_noted_after(ISS, Some("s1"), "sub", Some(&acme), logout)
            .await
            .unwrap(),
        "a login called back after the logout"
    );

    let [note, _] = logout_note::keys_of_logout(ISS, Some("s1"), Some("sub"), Some(&acme))[..]
    else {
        panic!("one key for the sid and one for the subject");
    };
    let left: i64 = s.client.ttl(s.note_key(&note)).await.unwrap();
    assert!((3_500..=3_600).contains(&left), "expires in {left} s");
}

/// The `sid` of a login stays on its subject record when its mapping is gone.
#[tokio::test]
#[ignore = "needs a live Valkey (VALKEY_URL)"]
async fn valkey_logout_a_subject_record_keeps_the_logins_sid() {
    let s = store("record_sid").await;
    let (alice, _, first, second, acme, _) = ids();
    for (session, sid) in [(first, Some("s-1")), (second, None)] {
        s.register_subject_session(ISS, "sub", sid, Some(acme), alice, session)
            .await
            .unwrap();
    }
    let mut listed = s.subject_sessions(ISS, "sub", Some(&acme)).await.unwrap();
    listed.sort_by_key(|held| held.sid.clone());
    assert_eq!(
        listed,
        [held(alice, second, None), held(alice, first, Some("s-1"))]
    );
}
