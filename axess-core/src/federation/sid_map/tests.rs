use super::*;
use crate::session::id::{SessionId, SessionKey};
use crate::testing::mock_random::MockRng;

const ISS: &str = "https://idp.example.com";
const OTHER: &str = "https://other.example.com";

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_700_000_000 + secs).unwrap()
}

fn user(label: &str) -> UserId {
    axess_identity::testing::user(label)
}

fn key(issuer: &str, sid: &str) -> SidKey {
    (issuer.to_string(), sid.to_string())
}

/// Insert as a user whose IdP subject is their local id (the unlinked case).
fn put(
    map: &SidMap,
    key: SidKey,
    user: UserId,
    session: SessionKey,
    at: Timestamp,
) -> Option<SidEntry> {
    map.insert(key, &user.to_string(), None, user, session, at)
}

/// Register a session of a user whose IdP subject is their local id.
fn reg(map: &SidMap, issuer: &str, user: UserId, session: SessionKey) {
    map.register_subject_session(issuer, &user.to_string(), None, None, user, session);
}

/// End every session of `subject` under `issuer` the way the back-channel
/// handler does once the registry has ended them: read the sessions, then
/// drop each one's mappings.
fn end_subject(map: &SidMap, issuer: &str, subject: &str) -> Vec<(UserId, SessionKey)> {
    let sessions = map.subject_sessions(issuer, subject);
    for (_, session) in &sessions {
        map.remove_session(session);
    }
    sessions
}

/// A deterministic stream of session keys.
struct Sessions(MockRng);

impl Sessions {
    fn new() -> Self {
        Self(MockRng::new(11))
    }
    fn next(&self) -> SessionKey {
        SessionKey::of(&SessionId::new(&self.0))
    }
}

/// Recompute the user index and check the queue against the entries; the
/// map's three structures must agree after every operation.
fn assert_consistent(map: &SidMap) {
    let state = map.lock();
    let mut expected: HashMap<(String, String), HashSet<String>> = HashMap::new();
    for ((issuer, sid), stored) in &state.entries {
        expected
            .entry((issuer.clone(), stored.subject.clone()))
            .or_default()
            .insert(sid.clone());
    }
    assert_eq!(
        state.by_subject, expected,
        "subject index must mirror the entries"
    );
    let mut sessions: HashMap<SessionKey, HashSet<SidKey>> = HashMap::new();
    for (key, stored) in &state.entries {
        sessions
            .entry(stored.session)
            .or_default()
            .insert(key.clone());
    }
    assert_eq!(
        state.keys_of_session, sessions,
        "session index must mirror the entries"
    );
    for (key, stored) in &state.entries {
        assert!(
            state
                .order
                .iter()
                .chain(&state.ended)
                .any(|(at, k)| k == key && *at == stored.at),
            "entry {key:?} must have a queue item"
        );
    }
}

#[test]
fn user_index_agrees_with_entries_across_inserts_displacements_and_removals() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (alice, bob) = (user("alice"), user("bob"));

    put(&map, key(ISS, "a"), alice, s.next(), at(0));
    put(&map, key(ISS, "b"), alice, s.next(), at(1));
    put(&map, key(OTHER, "a"), alice, s.next(), at(2));
    put(&map, key(ISS, "c"), bob, s.next(), at(3));
    assert_consistent(&map);

    // The same (issuer, sid) now belongs to bob: alice's index entry moves.
    let displaced = put(&map, key(ISS, "a"), bob, s.next(), at(4));
    assert_eq!(displaced.map(|e| e.0), Some(alice));
    assert_consistent(&map);

    map.remove_if(&key(ISS, "b"), |_| true);
    assert_consistent(&map);
    assert_eq!(map.len(), 3);
}

#[test]
fn ending_a_subject_ends_only_that_subject_under_that_issuer() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (alice, bob) = (user("alice"), user("bob"));
    let (a1, a2, a_other, b1) = (s.next(), s.next(), s.next(), s.next());
    put(&map, key(ISS, "1"), alice, a1, at(0));
    put(&map, key(ISS, "2"), alice, a2, at(1));
    put(&map, key(OTHER, "1"), alice, a_other, at(2));
    put(&map, key(ISS, "3"), bob, b1, at(3));

    let mut taken: Vec<SessionKey> = end_subject(&map, ISS, &alice.to_string())
        .into_iter()
        .map(|(_, session)| session)
        .collect();
    taken.sort();
    let mut expected = vec![a1, a2];
    expected.sort();
    assert_eq!(taken, expected);

    assert_eq!(map.len(), 2);
    assert!(map.contains_key(&key(OTHER, "1")), "other issuer untouched");
    assert!(map.contains_key(&key(ISS, "3")), "other subject untouched");
    assert!(end_subject(&map, ISS, &alice.to_string()).is_empty());
    assert_consistent(&map);
}

/// A linked account: the IdP's subject is not the local user id, and a
/// subject-only logout still reaches the session, reporting the local user
/// the session is registered under.
#[test]
fn a_linked_subject_finds_its_sessions_under_the_local_user() {
    let map = SidMap::new();
    let s = Sessions::new();
    let local = user("local-user");
    let (with_sid, without_sid) = (s.next(), s.next());
    map.insert(
        key(ISS, "s1"),
        "google-oauth2|1234",
        None,
        local,
        with_sid,
        at(0),
    );
    map.register_subject_session(ISS, "google-oauth2|1234", None, None, local, with_sid);
    map.register_subject_session(ISS, "google-oauth2|1234", None, None, local, without_sid);

    // The local id names nobody to the IdP.
    assert!(end_subject(&map, ISS, &local.to_string()).is_empty());
    assert_eq!(map.len(), 1);

    let mut taken = end_subject(&map, ISS, "google-oauth2|1234");
    taken.sort_by_key(|(_, session)| session.to_string());
    let mut expected = vec![(local, with_sid), (local, without_sid)];
    expected.sort_by_key(|(_, session)| session.to_string());
    assert_eq!(taken, expected);
    assert!(map.is_empty());
    assert_eq!(map.subject_len(), 0);
    assert_consistent(&map);
}

/// Inserting one key again at one instant, as a frozen clock does, keeps one
/// queue item, so the queue cannot outgrow the map.
#[test]
fn reinserting_a_key_at_the_same_instant_does_not_grow_the_queue() {
    let map = SidMap::new();
    let s = Sessions::new();
    let u = user("u");
    for _ in 0..1_000 {
        put(&map, key(ISS, "x"), u, s.next(), at(0));
    }
    assert_eq!(map.len(), 1);
    assert!(
        map.lock().order.len() <= 2 + QUEUE_SLACK,
        "queue held {}",
        map.lock().order.len()
    );
    assert_eq!(map.evict_oldest(10).len(), 1, "eviction still removes it");
    assert!(map.is_empty());
}

/// A replaced or removed entry leaves nothing in the time order, so a pass of
/// `max` removes `max` live entries.
#[test]
fn replaced_and_removed_entries_do_not_count_toward_the_eviction_budget() {
    let map = SidMap::new();
    let s = Sessions::new();
    let u = user("u");
    // Key "a" is replaced, leaving its first queue item stale; "gone" is
    // removed, leaving another.
    put(&map, key(ISS, "a"), u, s.next(), at(0));
    put(&map, key(ISS, "a"), u, s.next(), at(1));
    put(&map, key(ISS, "gone"), u, s.next(), at(2));
    map.remove_if(&key(ISS, "gone"), |_| true);
    put(&map, key(ISS, "b"), u, s.next(), at(3));

    let evicted = map.evict_oldest(2);

    assert_eq!(evicted.len(), 2, "both live entries went in one pass");
    assert!(map.is_empty());
    assert_consistent(&map);
}

/// Take out what is due before `cutoff`, as a login does for the sessions
/// that ended.
fn age_out(map: &SidMap, cutoff: Timestamp, max: usize) -> Vec<(SidKey, SidEntry)> {
    let due = map.mappings_before(cutoff, max);
    for (key, (_, session, _)) in &due {
        assert!(map.remove_if(key, |held| held.1 == *session).is_some());
    }
    due
}

/// A renewed mapping is due by its new time and stays indexed as it was. A
/// mapping another session took since is not renewed.
#[test]
fn a_renewed_mapping_is_due_by_its_new_time() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (u, held) = (user("u"), s.next());
    put(&map, key(ISS, "x"), u, held, at(0));
    put(&map, key(ISS, "y"), u, s.next(), at(10));

    assert!(map.renew(&key(ISS, "x"), &held, at(1_000)));
    assert!(!map.renew(&key(ISS, "y"), &held, at(1_000)));
    assert!(!map.renew(&key(ISS, "z"), &held, at(1_000)));

    let due = map.mappings_before(at(1_000), 10);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0, key(ISS, "y"));
    assert_eq!(map.len(), 2, "reading what is due removes nothing");
    assert_consistent(&map);
}

#[test]
fn ageing_out_costs_the_batch_and_leaves_the_rest() {
    let map = SidMap::new();
    let s = Sessions::new();
    let u = user("u");
    for n in 0..1_000 {
        put(&map, key(ISS, &n.to_string()), u, s.next(), at(n));
    }
    // Everything before t=500 is due; only 128 are taken per call.
    let first = age_out(&map, at(500), 128);
    assert_eq!(first.len(), 128);
    assert_eq!(map.len(), 872);
    assert_eq!(first[0].0, key(ISS, "0"), "oldest first");
    assert_eq!(first[127].0, key(ISS, "127"));

    // Draining the backlog takes the other 372 due entries, no more.
    let rest = age_out(&map, at(500), 10_000);
    assert_eq!(rest.len(), 372);
    assert_eq!(map.len(), 500);
    assert!(age_out(&map, at(500), 10_000).is_empty());
    assert_consistent(&map);
}

#[test]
fn a_replaced_mapping_is_not_aged_out_under_its_old_time() {
    let map = SidMap::new();
    let s = Sessions::new();
    let u = user("u");
    put(&map, key(ISS, "x"), u, s.next(), at(0));
    // Re-login with the same sid refreshes the mapping.
    put(&map, key(ISS, "x"), u, s.next(), at(1_000));

    assert!(age_out(&map, at(500), 10).is_empty());
    assert_eq!(
        map.len(),
        1,
        "the refreshed mapping outlives the stale queue item"
    );
    assert_eq!(age_out(&map, at(2_000), 10).len(), 1);
}

#[test]
fn evict_oldest_takes_in_insertion_order() {
    let map = SidMap::new();
    let s = Sessions::new();
    let u = user("u");
    for n in 0..10 {
        put(&map, key(ISS, &n.to_string()), u, s.next(), at(n));
    }
    let evicted = map.evict_oldest(3);
    let sids: Vec<_> = evicted.iter().map(|(k, _)| k.1.clone()).collect();
    assert_eq!(sids, ["0", "1", "2"]);
    assert_eq!(map.len(), 7);
}

#[test]
fn the_queue_stays_a_small_multiple_of_the_map_under_churn() {
    let map = SidMap::new();
    let s = Sessions::new();
    let u = user("u");
    // Every login is followed by its logout: the map stays at one entry
    // while 5,000 queue items would pile up if stale ones were never shed.
    for n in 0..5_000 {
        put(&map, key(ISS, &n.to_string()), u, s.next(), at(n));
        if n > 0 {
            map.remove_if(&key(ISS, &(n - 1).to_string()), |_| true);
        }
    }
    assert_eq!(map.len(), 1);
    let queued = map.lock().order.len();
    assert!(queued <= 2 + QUEUE_SLACK + 2, "queue grew to {queued}");
    assert_consistent(&map);
}

#[test]
fn remove_session_unwinds_one_login() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (keep, drop) = (s.next(), s.next());
    put(&map, key(ISS, "keep"), user("a"), keep, at(0));
    put(&map, key(ISS, "drop"), user("b"), drop, at(1));
    assert_eq!(map.remove_session(&drop), 1);
    assert_eq!(map.remove_session(&drop), 0);
    assert!(map.contains_key(&key(ISS, "keep")));
    assert_consistent(&map);
}

// ── subject registry ─────────────────────────────────────────────────────────

#[test]
fn subject_sessions_are_per_issuer_and_user() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (alice, bob) = (user("alice"), user("bob"));
    let (a1, a2, other, b1) = (s.next(), s.next(), s.next(), s.next());
    reg(&map, ISS, alice, a1);
    reg(&map, ISS, alice, a2);
    reg(&map, ISS, alice, a2);
    reg(&map, OTHER, alice, other);
    reg(&map, ISS, bob, b1);
    assert_eq!(map.subject_len(), 4, "a repeated registration counts once");

    let sub = |u: &UserId| u.to_string();
    let mut taken: Vec<SessionKey> = end_subject(&map, ISS, &sub(&alice))
        .into_iter()
        .map(|(_, session)| session)
        .collect();
    taken.sort_by_key(|id| id.to_string());
    let mut expected = vec![a1, a2];
    expected.sort_by_key(|id| id.to_string());
    assert_eq!(taken, expected);
    assert_eq!(map.subject_len(), 2);
    assert!(end_subject(&map, ISS, &sub(&alice)).is_empty());
    assert_eq!(end_subject(&map, OTHER, &sub(&alice)), vec![(alice, other)]);
    assert_eq!(end_subject(&map, ISS, &sub(&bob)), vec![(bob, b1)]);
}

#[test]
fn ending_a_subject_also_drops_its_sid_entries() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    let (with_sid, without) = (s.next(), s.next());
    put(&map, key(ISS, "a"), alice, with_sid, at(0));
    reg(&map, ISS, alice, with_sid);
    reg(&map, ISS, alice, without);

    let taken = end_subject(&map, ISS, &alice.to_string());

    assert_eq!(taken.len(), 2, "the shared session is reported once");
    assert!(map.is_empty());
    assert_consistent(&map);
}

#[test]
fn ending_a_session_through_the_sid_paths_forgets_its_subject_entry() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    let (by_remove, by_user, by_session) = (s.next(), s.next(), s.next());
    for (sid, session) in [("r", by_remove), ("u", by_user), ("s", by_session)] {
        put(&map, key(ISS, sid), alice, session, at(0));
        reg(&map, ISS, alice, session);
    }
    assert_eq!(map.subject_len(), 3);

    map.remove_if(&key(ISS, "r"), |_| true).expect("mapped");
    assert_eq!(map.subject_len(), 2);
    assert_eq!(map.remove_session(&by_session), 1);
    assert_eq!(map.subject_len(), 1);
    assert_eq!(
        end_subject(&map, ISS, &alice.to_string()),
        vec![(alice, by_user)]
    );
    assert_eq!(map.subject_len(), 0);
}

/// Dropping sid entries at capacity leaves the subject registry alone, since
/// their sessions may live; an aged entry goes with its session's record.
#[test]
fn a_capacity_eviction_keeps_the_subject_entries() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    for n in 0..3 {
        let session = s.next();
        put(&map, key(ISS, &format!("sid-{n}")), alice, session, at(n));
        reg(&map, ISS, alice, session);
    }
    assert_eq!(map.evict_oldest(2).len(), 2);
    assert_eq!(age_out(&map, at(100), 10).len(), 1);
    assert!(map.is_empty());
    assert_eq!(map.subject_len(), 2);
}

#[test]
fn the_sweep_rotates_through_live_triples_and_skips_forgotten_ones() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    let ids: Vec<SessionKey> = (0..4).map(|_| s.next()).collect();
    for id in &ids {
        reg(&map, ISS, alice, *id);
    }
    map.forget_subject_session(ISS, &alice, &ids[1]);

    let first = map.sweep_subject_candidates(2);
    let second = map.sweep_subject_candidates(2);
    let mut seen: Vec<SessionKey> = first.iter().chain(&second).map(|t| t.2).collect();
    seen.sort_by_key(|id| id.to_string());
    seen.dedup();
    assert_eq!(
        seen.len(),
        3,
        "every live triple is visited, the forgotten one never"
    );
    assert!(!seen.contains(&ids[1]));
}

/// A triple forgotten and registered again before the sweep reached its old
/// queue item has two items. One sweep still names the session once.
#[test]
fn a_sweep_names_a_session_once_though_it_was_registered_again() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    let id = s.next();
    reg(&map, ISS, alice, id);
    map.forget_subject_session(ISS, &alice, &id);
    reg(&map, ISS, alice, id);

    let swept = map.sweep_subject_candidates(2);
    assert_eq!(swept.len(), 1, "{swept:?}");
}

#[test]
fn the_sweep_queue_stays_bounded_when_sessions_are_forgotten() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    for _ in 0..1_000 {
        let session = s.next();
        reg(&map, ISS, alice, session);
        map.forget_subject_session(ISS, &alice, &session);
    }
    let queued = map.lock().subject_order.len();
    assert!(
        queued <= 2 * map.subject_len() + QUEUE_SLACK + 1,
        "queue held {queued}"
    );
}

/// An entry stamped before its predecessors, as happens after the clock
/// steps back, still ages out on schedule. The order is by the time an entry
/// carries, not by when it arrived, so the older stamp is not stuck behind a
/// newer one at the front.
#[test]
fn an_entry_stamped_before_its_predecessors_ages_out_on_schedule() {
    let map = SidMap::new();
    let s = Sessions::new();
    let u = user("u");
    // Arrives first and is recent; the clock then steps back an hour and the
    // next login is stamped long before it.
    put(&map, key(ISS, "recent"), u, s.next(), at(10_000));
    put(&map, key(ISS, "stepped-back"), u, s.next(), at(0));

    let aged = age_out(&map, at(5_000), 10);

    let sids: Vec<_> = aged.iter().map(|(k, _)| k.1.clone()).collect();
    assert_eq!(
        sids,
        ["stepped-back"],
        "the old stamp is due, the recent one is not"
    );
    assert!(map.contains_key(&key(ISS, "recent")));
    assert_consistent(&map);
}

/// The fan-out order of a subject logout is the same on every run: the
/// registry is a hash set, and its iteration order is not.
#[test]
fn a_subject_logout_returns_its_sessions_in_a_fixed_order() {
    let u = user("u");
    let s = Sessions::new();
    let sessions: Vec<_> = (0..16).map(|_| s.next()).collect();
    let mut expected: Vec<(UserId, SessionKey)> = sessions.iter().map(|x| (u, *x)).collect();
    expected.sort_unstable();
    // Fresh maps get fresh hasher keys; the output must not depend on them.
    for _ in 0..8 {
        let map = SidMap::new();
        for session in &sessions {
            reg(&map, ISS, u, *session);
        }
        let taken = end_subject(&map, ISS, &u.to_string());
        assert_eq!(taken, expected);
    }
}

/// A mapping the displacing login took out can be put back, with its
/// original insertion time, while the key is still vacant; not over a newer
/// mapping, and for a session that ended as that of an ended one.
#[test]
fn a_displaced_mapping_is_restored_only_into_a_vacant_key() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (a, b) = (user("a"), user("b"));
    let (sa, sb) = (s.next(), s.next());
    reg(&map, ISS, a, sa);
    map.insert(key(ISS, "x"), &a.to_string(), None, a, sa, at(5));

    let displaced = map
        .insert_displacing(key(ISS, "x"), &b.to_string(), None, b, sb, at(9))
        .expect("a's mapping is displaced");
    assert_eq!((displaced.user, displaced.session), (a, sa));
    assert_eq!(displaced.inserted_at, at(5));

    // The key is taken, so nothing is restored over it.
    assert_eq!(
        map.restore_if_vacant(key(ISS, "x"), displaced.clone()),
        RestoreOutcome::Taken
    );
    assert_eq!(map.get(&key(ISS, "x")).map(|e| e.0), Some(b));

    map.remove_session(&sb);
    assert_eq!(
        map.restore_if_vacant(key(ISS, "x"), displaced.clone()),
        RestoreOutcome::Restored
    );
    assert_eq!(map.get(&key(ISS, "x")), Some((a, sa, at(5))));
    assert_consistent(&map);

    // An ended session is no session of the subject again, and its mapping
    // is back as one that no longer counts.
    map.remove_if(&key(ISS, "x"), |_| true);
    assert_eq!(
        map.restore_if_vacant(key(ISS, "x"), displaced),
        RestoreOutcome::Gone
    );
    assert_eq!(map.get(&key(ISS, "x")), Some((a, sa, at(5))));
    assert_eq!(map.subject_sessions(ISS, "sub-a"), vec![]);
    assert_eq!(map.unended(), 0);
    assert_consistent(&map);
}

/// A mapping and a subject record carry the tenant they were recorded for. A
/// tenant scope sees that tenant's records only; no scope sees all; a record
/// made without a tenant is out of reach of every tenant scope.
#[test]
fn a_tenant_scope_sees_only_that_tenants_records() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (a, b, c) = (user("a"), user("b"), user("c"));
    let (sa, sb, sc) = (s.next(), s.next(), s.next());
    let (acme, beta) = (
        axess_identity::testing::tenant("acme"),
        axess_identity::testing::tenant("beta"),
    );
    for (u, session, tenant, sid) in [
        (a, sa, Some(acme), "sid-a"),
        (b, sb, Some(beta), "sid-b"),
        (c, sc, None, "sid-c"),
    ] {
        map.register_subject_session(ISS, "sub", None, tenant, u, session);
        map.insert_displacing(key(ISS, sid), "sub", tenant, u, session, at(1));
    }

    assert_eq!(
        map.subject_sessions_in(ISS, "sub", Some(&acme)),
        vec![(a, sa)]
    );
    assert_eq!(
        map.subject_sessions_in(ISS, "sub", Some(&beta)),
        vec![(b, sb)]
    );
    let mut all = vec![(a, sa), (b, sb), (c, sc)];
    all.sort_unstable();
    assert_eq!(map.subject_sessions_in(ISS, "sub", None), all);
    assert_eq!(map.subject_sessions(ISS, "sub"), all);

    assert!(map.get_in(&key(ISS, "sid-a"), Some(&acme)).is_some());
    assert!(map.get_in(&key(ISS, "sid-a"), Some(&beta)).is_none());
    assert!(map.get_in(&key(ISS, "sid-c"), Some(&acme)).is_none());
    assert!(map.get_in(&key(ISS, "sid-c"), None).is_some());
}

/// A displaced mapping keeps its tenant through a restore.
#[test]
fn a_restored_mapping_keeps_its_tenant() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (a, b) = (user("a"), user("b"));
    let (sa, sb) = (s.next(), s.next());
    let acme = axess_identity::testing::tenant("acme");
    map.register_subject_session(ISS, "sub-a", None, Some(acme), a, sa);
    map.register_subject_session(ISS, "sub-b", None, Some(acme), b, sb);
    map.insert_displacing(key(ISS, "x"), "sub-a", Some(acme), a, sa, at(5));
    let displaced = map
        .insert_displacing(key(ISS, "x"), "sub-b", Some(acme), b, sb, at(9))
        .expect("displaced");
    assert_eq!(displaced.tenant, Some(acme));
    map.remove_session(&sb);
    assert_eq!(
        map.restore_if_vacant(key(ISS, "x"), displaced),
        RestoreOutcome::Restored
    );
    assert!(map.get_in(&key(ISS, "x"), Some(&acme)).is_some());
}

/// A session is one login: registered again under another subject record it
/// leaves the first. Each part of the record (issuer, subject, tenant, user)
/// moves it on its own.
#[test]
fn a_session_registered_under_another_subject_record_leaves_the_first() {
    let s = Sessions::new();
    let (alice, bob) = (user("alice"), user("bob"));
    let (acme, beta) = (
        axess_identity::testing::tenant("acme"),
        axess_identity::testing::tenant("beta"),
    );

    let map = SidMap::new();
    let id = s.next();
    map.register_subject_session(ISS, "sub", None, Some(acme), alice, id);
    map.register_subject_session(OTHER, "sub", None, Some(acme), alice, id);
    assert!(map.subject_sessions(ISS, "sub").is_empty(), "the issuer");
    assert_eq!(map.subject_sessions(OTHER, "sub"), vec![(alice, id)]);
    assert_eq!(map.subject_len(), 1);

    let map = SidMap::new();
    map.register_subject_session(ISS, "sub", None, Some(acme), alice, id);
    map.register_subject_session(ISS, "other-sub", None, Some(acme), alice, id);
    assert!(map.subject_sessions(ISS, "sub").is_empty(), "the subject");
    assert_eq!(map.subject_sessions(ISS, "other-sub"), vec![(alice, id)]);

    let map = SidMap::new();
    map.register_subject_session(ISS, "sub", None, Some(acme), alice, id);
    map.register_subject_session(ISS, "sub", None, Some(beta), alice, id);
    assert!(
        map.subject_sessions_in(ISS, "sub", Some(&acme)).is_empty(),
        "the tenant"
    );
    assert_eq!(
        map.subject_sessions_in(ISS, "sub", Some(&beta)),
        vec![(alice, id)]
    );

    let map = SidMap::new();
    map.register_subject_session(ISS, "sub", None, Some(acme), alice, id);
    map.register_subject_session(ISS, "sub", None, Some(acme), bob, id);
    assert_eq!(
        map.subject_sessions(ISS, "sub"),
        vec![(bob, id)],
        "the user"
    );
}

/// A session registered again under the record it already has adds nothing:
/// the sweep queue holds it once, so it does not take a second place in a
/// sweep from a session behind it.
#[test]
fn registering_a_session_again_under_the_same_record_adds_nothing() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    let acme = axess_identity::testing::tenant("acme");
    let (first, second) = (s.next(), s.next());
    map.register_subject_session(ISS, "sub", None, Some(acme), alice, first);
    map.register_subject_session(ISS, "sub", None, Some(acme), alice, first);
    map.register_subject_session(ISS, "sub", None, Some(acme), alice, second);

    assert_eq!(map.lock().subject_order.len(), 2);
    let swept: Vec<SessionKey> = map
        .sweep_subject_candidates(2)
        .into_iter()
        .map(|triple| triple.2)
        .collect();
    assert_eq!(swept, vec![first, second]);
}

/// The sweep queue is compacted when it holds more than twice the registry
/// plus the slack, and not one item sooner. Compaction keeps the item of
/// each live record and drops the rest, the item a moved session left under
/// its first issuer among them.
#[test]
fn the_sweep_queue_is_compacted_past_twice_the_registry_plus_the_slack() {
    let map = SidMap::new();
    let s = Sessions::new();
    let alice = user("alice");
    let queued = |map: &SidMap| map.lock().subject_order.len();

    let live: Vec<SessionKey> = (0..3).map(|_| s.next()).collect();
    for id in &live {
        reg(&map, ISS, alice, *id);
    }
    reg(&map, OTHER, alice, live[0]);
    assert_eq!(queued(&map), 4, "three sessions and the move's stale item");

    // Sessions that come and go: each leaves a dead item. While one is
    // registered the registry holds four records.
    let bound = 2 * 4 + QUEUE_SLACK;
    for _ in 0..bound - 4 {
        let gone = s.next();
        reg(&map, ISS, alice, gone);
        map.forget_subject_session(ISS, &alice, &gone);
    }
    assert_eq!(queued(&map), bound, "at the bound nothing is dropped");

    let stays = s.next();
    reg(&map, ISS, alice, stays);
    assert_eq!(
        queued(&map),
        4,
        "past the bound the queue holds one item per live record"
    );
    let mut swept: Vec<(String, SessionKey)> = map
        .sweep_subject_candidates(8)
        .into_iter()
        .map(|(issuer, _, session)| (issuer, session))
        .collect();
    swept.sort();
    let mut expected = vec![
        (OTHER.to_string(), live[0]),
        (ISS.to_string(), live[1]),
        (ISS.to_string(), live[2]),
        (ISS.to_string(), stays),
    ];
    expected.sort();
    assert_eq!(swept, expected);
}

/// Two sessions whose keys share their first eight characters, and so print
/// alike in a log line, are two sessions to the map: removing one leaves the
/// other's mapping and subject record.
#[test]
fn two_keys_that_log_alike_are_two_sessions() {
    let map = SidMap::new();
    let mut second_bytes = [0x5c; 32];
    second_bytes[31] = 0x5d;
    let (first, second) = (
        SessionKey::from_bytes([0x5c; 32]),
        SessionKey::from_bytes(second_bytes),
    );
    assert_eq!(first.prefix().to_string(), second.prefix().to_string());
    let alice = user("alice");
    for (sid, session) in [("sid-1", first), ("sid-2", second)] {
        reg(&map, ISS, alice, session);
        put(&map, key(ISS, sid), alice, session, at(0));
    }
    let mut both = vec![(alice, first), (alice, second)];
    both.sort();
    assert_eq!(map.subject_sessions(ISS, &alice.to_string()), both);

    assert_eq!(map.remove_session(&first), 1, "ending one ends one mapping");
    assert_eq!(
        map.subject_sessions(ISS, &alice.to_string()),
        vec![(alice, second)],
        "the other session is still the subject's"
    );
    assert_eq!(map.get(&key(ISS, "sid-2")).map(|e| e.1), Some(second));
    assert_consistent(&map);
}

/// What the login path writes owes a displaced session an end, from the time
/// of the mapping that displaced it, until the end is settled or the mapping
/// is put back; a mapping of the same session written again owes nothing,
/// and neither does a plain `insert`.
#[test]
fn a_displaced_session_is_owed_an_end_until_it_is_settled_or_put_back() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (a, b) = (user("a"), user("b"));
    let (sa, sb) = (s.next(), s.next());
    reg(&map, ISS, a, sa);
    reg(&map, ISS, b, sb);
    map.insert_owing(key(ISS, "x"), "sub", None, a, sa, at(1));
    map.insert_owing(key(ISS, "x"), "sub", None, a, sa, at(2));
    assert!(map.owed_ends_before(at(100), 8).is_empty());

    map.insert_owing(key(ISS, "x"), "sub", None, b, sb, at(5));
    assert_eq!(
        map.owed_ends_before(at(6), 8),
        vec![(ISS.to_string(), a, sa)]
    );
    assert!(
        map.owed_ends_before(at(5), 8).is_empty(),
        "only ends owed since before the cutoff"
    );
    assert!(map.owed_ends_before(at(6), 0).is_empty());
    assert!(map.settle_owed_end(&sa));
    assert!(!map.settle_owed_end(&sa), "settled once");
    assert!(map.owed_ends_before(at(100), 8).is_empty());

    // Displaced again, then put back: no longer owed.
    map.insert_owing(key(ISS, "y"), "sub", None, a, sa, at(10));
    let displaced = map
        .insert_owing(key(ISS, "y"), "sub", None, b, sb, at(11))
        .expect("a's mapping under y is displaced");
    assert_eq!(map.owed_ends_before(at(12), 8).len(), 1);
    map.remove_if(&key(ISS, "y"), |entry| entry.1 == sb);
    assert_eq!(
        map.restore_if_vacant(key(ISS, "y"), displaced),
        RestoreOutcome::Restored
    );
    assert!(map.owed_ends_before(at(100), 8).is_empty());

    put(&map, key(ISS, "z"), a, sa, at(20));
    put(&map, key(ISS, "z"), b, sb, at(21));
    assert!(
        map.owed_ends_before(at(100), 8).is_empty(),
        "a plain insert owes nothing"
    );
}

/// The owed ends come oldest first, at most the number asked for.
#[test]
fn owed_ends_come_oldest_first_within_the_bound() {
    let map = SidMap::new();
    let s = Sessions::new();
    let owner = user("a");
    let sessions: Vec<SessionKey> = (0..4).map(|_| s.next()).collect();
    for (n, session) in sessions.iter().enumerate() {
        let sid = format!("sid-{n}");
        let t = i64::try_from(n).unwrap();
        map.insert_owing(key(ISS, &sid), "sub", None, owner, *session, at(10 - t));
        map.insert_owing(key(ISS, &sid), "sub", None, owner, s.next(), at(10 - t));
    }
    let owed: Vec<SessionKey> = map
        .owed_ends_before(at(100), 3)
        .into_iter()
        .map(|(_, _, session)| session)
        .collect();
    assert_eq!(owed, vec![sessions[3], sessions[2], sessions[1]]);
}

/// What a subject's sessions are answered with says which `sid` each came
/// with, for one only the `sid`'s own entry knows as for a registered one.
#[test]
fn a_subjects_sessions_are_answered_with_their_sids() {
    let map = SidMap::new();
    let s = Sessions::new();
    let (registered, mapped, alice) = (s.next(), s.next(), user("alice"));
    map.register_subject_session(ISS, "sub", Some("sid-r"), None, alice, registered);
    map.insert_displacing(key(ISS, "sid-m"), "sub", None, alice, mapped, at(1));

    let mut answered: Vec<_> = map
        .subject_records_in(ISS, "sub", None)
        .into_iter()
        .map(|held| (held.sid, held.session))
        .collect();
    answered.sort_unstable();
    let sid = |sid: &str| Some(sid.to_owned());
    assert_eq!(
        answered,
        [(sid("sid-m"), mapped), (sid("sid-r"), registered)]
    );
}

/// A session leaves the subject registry only for the issuer and the user it
/// was recorded under: one of the two alone forgets nothing, so a logout by
/// `sub` still reaches the session.
#[test]
fn a_subject_record_is_forgotten_only_for_its_own_issuer_and_user() {
    let map = SidMap::new();
    let session = Sessions::new().next();
    let (alice, bob) = (user("alice"), user("bob"));
    reg(&map, ISS, alice, session);

    assert!(!map.forget_subject_session(ISS, &bob, &session));
    assert!(!map.forget_subject_session(OTHER, &alice, &session));
    assert_eq!(
        map.subject_sessions(ISS, &alice.to_string()),
        vec![(alice, session)]
    );

    assert!(map.forget_subject_session(ISS, &alice, &session));
    assert_eq!(map.subject_len(), 0);
}

/// The sweep names a session by the record it has now. A session registered
/// again under another issuer, or for another user, leaves an older item in
/// the queue; that item is dropped and the current one keeps its place.
#[test]
fn the_sweep_names_a_session_registered_again_by_its_current_record() {
    let map = SidMap::new();
    let sessions = Sessions::new();
    let (moved_issuer, moved_user) = (sessions.next(), sessions.next());
    let (alice, bob) = (user("alice"), user("bob"));
    reg(&map, ISS, alice, moved_issuer);
    reg(&map, OTHER, alice, moved_issuer);
    reg(&map, ISS, alice, moved_user);
    reg(&map, ISS, bob, moved_user);

    let current = vec![
        (OTHER.to_string(), alice, moved_issuer),
        (ISS.to_string(), bob, moved_user),
    ];
    assert_eq!(map.sweep_subject_candidates(8), current);
    assert_eq!(
        map.sweep_subject_candidates(8),
        current,
        "the current records stay in the queue"
    );
}

/// A map is empty until a `sid` is mapped and not after.
#[test]
fn a_map_with_a_mapping_is_not_empty() {
    let map = SidMap::new();
    assert!(map.is_empty());
    put(
        &map,
        key(ISS, "sid-1"),
        user("alice"),
        Sessions::new().next(),
        at(0),
    );
    assert!(!map.is_empty());
}
