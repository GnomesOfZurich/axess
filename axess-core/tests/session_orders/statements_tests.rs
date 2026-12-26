//! A row that lost its entry is found, whatever else went wrong in its order:
//! a call that failed excuses the session it was made for, once a request was
//! ending that session, and no other.

use std::collections::BTreeSet;
use std::time::Duration;

use axess_core::session::data::EndingClaim;
use axess_core::session::{AuthState, SessionData, SessionEndReason, SessionKey};
use axess_core::testing::{MockClock, fixtures as common};

use crate::ledger::{Caller, Ledger, Person, Row};
use crate::statements::still_ending;

const TTL: Duration = Duration::from_secs(3600);

const CALLER: Caller = Caller {
    lane: 0,
    signs_in: false,
    signs_out: false,
    steps_up: false,
    layer_asks: true,
};

fn key(byte: u8) -> SessionKey {
    SessionKey::from_bytes([byte; 32])
}

/// A signed-in row of alice's.
fn signed_in() -> Row {
    let data = SessionData {
        auth_state: AuthState::Authenticated {
            user_id: Person::Alice.id(),
            tenant_id: common::tid("t1"),
            authn_time: MockClock::reference_time(),
            signed_in_at: MockClock::reference_time(),
            factors_completed: Vec::new(),
            impersonator: None,
            ldap_groups: None,
            assurance: Vec::new(),
        },
        ..SessionData::default()
    };
    Row::new(data, TTL)
}

/// The session of the browser had the keys 1 and then 2, and another session
/// has the key 9. No entry is left for either.
fn without_entries() -> Ledger {
    let mut ledger = Ledger::default();
    ledger.stored(key(1), Some(signed_in()), CALLER);
    ledger.moved(key(1), key(2), Some(signed_in()), CALLER);
    ledger.stored(key(9), Some(signed_in()), CALLER);
    ledger
}

fn excused(ledger: &Ledger) -> BTreeSet<SessionKey> {
    still_ending(ledger, &BTreeSet::new())
}

/// How an order leaves the ledger.
type Order = fn(&mut Ledger);

#[test]
fn a_row_without_an_entry_is_found() {
    let orders: [(&str, Order); 8] = [
        ("nothing went wrong", |_| {}),
        ("a call on its row failed, and nobody was ending it", |l| {
            l.unanswered_rows.insert(key(2));
        }),
        ("its rotation was not answered, and nobody ended it", |l| {
            l.unrotated.insert(key(1));
        }),
        ("a sign-out took its entry, and every call answered", |l| {
            l.signed_out.insert(key(1));
        }),
        ("a kick took its entry, and every call answered", |l| {
            l.asked.insert(key(2));
        }),
        ("its ending is recorded, and every call answered", |l| {
            l.ended.insert(key(1));
        }),
        (
            "a sign-out was not answered, and a trace leads to it",
            |l| {
                l.layer_asks = false;
                l.signed_out.insert(key(2));
                l.kept.insert(key(1));
            },
        ),
        ("the calls that failed were another session's", |l| {
            l.signed_out.insert(key(1));
            l.ended.insert(key(1));
            l.unanswered_rows.insert(key(9));
            l.unrotated.insert(key(9));
        }),
    ];
    for (name, order) in orders {
        let mut ledger = without_entries();
        order(&mut ledger);
        assert_eq!(excused(&ledger), BTreeSet::new(), "{name}");
    }
}

#[test]
fn a_session_whose_ending_failed_midway_is_left_to_the_next_request() {
    let orders: [(&str, Order); 6] = [
        ("the audit log did not take the ending", |l| {
            l.unrecorded.insert(key(2));
        }),
        ("the row carries the claim of an ending", |l| {
            let mut row = signed_in();
            let now = MockClock::reference_time();
            row.data.ending = Some(EndingClaim::new(now, SessionEndReason::NotTracked));
            l.stored(key(2), Some(row), CALLER);
        }),
        ("a sign-out took it, and the row did not answer", |l| {
            l.signed_out.insert(key(1));
            l.unanswered_rows.insert(key(2));
        }),
        ("a kick took it, and the row did not answer", |l| {
            l.asked.insert(key(2));
            l.unanswered_rows.insert(key(1));
        }),
        ("a sign-out was not answered, and the layer asks", |l| {
            l.signed_out.insert(key(2));
            l.kept.insert(key(1));
        }),
        ("its ending is recorded, its rotation unanswered", |l| {
            l.ended.insert(key(1));
            l.unrotated.insert(key(1));
        }),
    ];
    for (name, order) in orders {
        let mut ledger = without_entries();
        order(&mut ledger);
        assert_eq!(excused(&ledger), BTreeSet::from([key(2)]), "{name}");
    }
}

/// An entry lets its session through, so no failed call excuses it.
#[test]
fn a_session_with_an_entry_is_never_excused() {
    let mut ledger = without_entries();
    ledger.signed_out.insert(key(1));
    ledger.unanswered_rows.insert(key(2));
    let held = BTreeSet::from([(Person::Alice, key(2))]);
    assert_eq!(still_ending(&ledger, &held), BTreeSet::new());
}
