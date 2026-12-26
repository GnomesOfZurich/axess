//! What is kept of a session that ended, for how long, and how many.

use super::super::SidLookup;
use super::*;
use crate::session::id::SessionId;
use crate::testing::mock_random::MockRng;

const ISS: &str = "https://idp.example.com";
const SUBJECT: &str = "subject-1";

fn at(secs: i64) -> Timestamp {
    Timestamp::from_unix_seconds(1_700_000_000 + secs).unwrap()
}

fn key(sid: &str) -> SidKey {
    (ISS.to_owned(), sid.to_owned())
}

fn alice() -> UserId {
    axess_identity::testing::user("alice")
}

struct World {
    map: SidMap,
    rng: MockRng,
}

impl World {
    fn new() -> Self {
        Self {
            map: SidMap::new(),
            rng: MockRng::new(5),
        }
    }

    /// A login of alice under `sid`, as the login path records it.
    fn login(&self, sid: &str, when: Timestamp) -> SessionKey {
        let session = SessionKey::of(&SessionId::new(&self.rng));
        self.map
            .insert(key(sid), SUBJECT, None, alice(), session, when);
        self.map
            .register_subject_session(ISS, SUBJECT, Some(sid), None, alice(), session);
        session
    }

    fn end(&self, session: &SessionKey) {
        assert!(self.map.forget_subject_session(ISS, &alice(), session));
    }
}

/// The mapping of a session that ended still names it, and is otherwise out
/// of the way: no session of the subject, not read by the daily check, not
/// counted, not evicted, and not renewed.
#[test]
fn an_ended_session_keeps_its_mapping_and_nothing_else() {
    let w = World::new();
    let gone = w.login("gone", at(0));
    let live = w.login("live", at(1));
    w.end(&gone);

    let named = w.map.look_up_in(&key("gone"), None);
    assert_eq!(named, SidLookup::Mapped((alice(), gone, at(0))));
    assert_eq!(
        w.map.subject_sessions(ISS, SUBJECT),
        vec![(alice(), live)],
        "the subject's sessions"
    );
    let checked = w.map.mappings_before(at(9), 9);
    assert_eq!(checked, vec![(key("live"), (alice(), live, at(1)))]);
    assert_eq!((w.map.unended(), w.map.len()), (1, 2), "counted, held");
    assert!(!w.map.renew(&key("gone"), &gone, at(5)), "not renewed");
    let evicted: Vec<SidKey> = w.map.evict_oldest(9).into_iter().map(|e| e.0).collect();
    assert_eq!(evicted, vec![key("live")]);
    assert!(w.map.contains_key(&key("gone")), "the eviction spares it");
}

/// Forgetting a session under another issuer or for another user ends no
/// mapping.
#[test]
fn a_mapping_ends_only_with_its_own_session() {
    let w = World::new();
    let session = w.login("one", at(0));
    let bob = axess_identity::testing::user("bob");

    w.map
        .forget_subject_session("https://b", &alice(), &session);
    w.map.forget_subject_session(ISS, &bob, &session);

    assert_eq!(w.map.unended(), 1);
}

/// It is kept for as long as a session may live, to the second, and goes at
/// the next login after that. One in use is held however old.
#[test]
fn an_ended_mapping_goes_when_its_session_could_not_have_lived_longer() {
    let w = World::new();
    let gone = w.login("gone", at(0));
    w.login("used", at(0));
    w.end(&gone);
    let kept = i64::try_from(DEFAULT_SID_TTL.as_secs()).unwrap();

    w.login("later", at(kept));
    assert!(w.map.contains_key(&key("gone")), "at its time");

    w.login("latest", at(kept + 1));
    assert!(!w.map.contains_key(&key("gone")), "past it");
    assert!(w.map.contains_key(&key("used")), "one in use stays");
    assert_eq!(w.map.len(), 3);
    assert!(
        !w.map.lock().keys_of_session.contains_key(&gone),
        "no index keeps the one that went"
    );
}

/// A login that carries the `sid` again takes the mapping over, and it is one
/// of a live session once more.
#[test]
fn a_login_takes_an_ended_mapping_over() {
    let w = World::new();
    let gone = w.login("one", at(0));
    w.end(&gone);

    let current = w.login("one", at(60));

    assert_eq!((w.map.unended(), w.map.len()), (1, 1));
    let named = w.map.look_up_in(&key("one"), None);
    assert_eq!(named, SidLookup::Mapped((alice(), current, at(60))));
}

/// With few live sessions the ended ones kept stop at `KEPT_AT_LEAST`, and
/// the oldest go first.
#[test]
fn the_ended_mappings_kept_are_bounded() {
    let w = World::new();
    let logins = KEPT_AT_LEAST + 2;
    for n in 0..logins {
        let when = at(i64::try_from(n).unwrap());
        let session = w.login(&format!("sid-{n}"), when);
        w.end(&session);
    }

    w.login("live", at(i64::try_from(logins).unwrap()));

    assert_eq!(w.map.len(), KEPT_AT_LEAST + 1, "the bound and the live one");
    assert!(!w.map.contains_key(&key("sid-1")), "the oldest went");
    assert!(w.map.contains_key(&key("sid-2")), "the next stays");
}
