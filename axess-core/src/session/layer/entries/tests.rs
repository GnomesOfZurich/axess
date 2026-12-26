//! What the ledger disposes of, for every fate of the row and every entry a
//! request may know.

use super::*;
use crate::authn::ids::TenantId;
use crate::session::id::SessionId;
use crate::testing::MockRng;
use axess_clock::Timestamp;

/// Two users and three keys: the one the request arrived with, the one it
/// minted, and one it minted before that.
struct Names {
    alice: UserId,
    bob: UserId,
    arrived: SessionKey,
    new: SessionKey,
    earlier: SessionKey,
}

fn names() -> Names {
    let rng = MockRng::new(7);
    let key = || SessionKey::of(&SessionId::new(&rng));
    Names {
        alice: UserId::new(&rng),
        bob: UserId::new(&rng),
        arrived: key(),
        new: key(),
        earlier: key(),
    }
}

fn signed_in(user: UserId) -> SessionData {
    let tenant = TenantId::new(&MockRng::new(8));
    let mut data = SessionData::default();
    data.auth_state
        .set_authenticated(user, tenant, Timestamp::UNIX_EPOCH);
    data
}

/// A ledger with `stored` as the loaded row's entry and `own` registered by
/// the request, in that order, each confirmed.
fn ledger(stored: Option<Entry>, own: &[Entry]) -> EntryLedger {
    let mut ledger = EntryLedger::of(stored.map(RowEntries::from).unwrap_or_default(), None);
    for entry in own {
        ledger.note(*entry);
        ledger.confirm(entry);
    }
    ledger
}

#[test]
fn a_session_that_stands_keeps_the_entry_that_is_moved_to_it() {
    let n = names();
    let known = ledger(Some((n.alice, n.arrived)), &[]);
    assert_eq!(known.held_beside(&n.alice, n.new), Some(n.arrived));
    let removed = known.settle(RowFate::Stands(n.new), &signed_in(n.alice));
    assert_eq!(removed, []);
}

#[test]
fn an_entry_made_under_the_new_key_is_the_one_kept() {
    let n = names();
    let known = ledger(
        Some((n.alice, n.arrived)),
        &[(n.alice, n.earlier), (n.alice, n.new)],
    );
    assert_eq!(known.held_beside(&n.alice, n.new), Some(n.new));
    let removed = known.settle(RowFate::Stands(n.new), &signed_in(n.alice));
    assert_eq!(removed, [(n.alice, n.earlier), (n.alice, n.arrived)]);
}

#[test]
fn an_unconfirmed_entry_is_removed_and_never_moved() {
    let n = names();
    let mut known = ledger(Some((n.alice, n.arrived)), &[]);
    known.note((n.alice, n.earlier));
    assert_eq!(known.held_for(&n.alice), Some(n.arrived));
    let removed = known.settle(RowFate::Stands(n.new), &signed_in(n.alice));
    assert_eq!(removed, [(n.alice, n.earlier)]);
}

#[test]
fn the_entry_of_the_person_the_session_was_goes_once_the_next_one_stands() {
    let n = names();
    let known = ledger(Some((n.alice, n.arrived)), &[(n.bob, n.new)]);
    let left = signed_in(n.bob);
    let stored = (n.alice, n.arrived);
    let own = (n.bob, n.new);
    assert_eq!(known.settle(RowFate::Stands(n.new), &left), [stored]);
    assert_eq!(known.settle(RowFate::Retired, &left), [own, stored]);
    // Not stored: the session she has goes on, and so does its entry.
    assert_eq!(known.settle(RowFate::Kept, &left), [own]);
    assert_eq!(known.settle(RowFate::Elsewhere, &left), [own]);
}

#[test]
fn a_guest_that_stands_leaves_no_entry() {
    let n = names();
    let known = ledger(Some((n.alice, n.arrived)), &[]);
    let removed = known.settle(RowFate::Stands(n.new), &SessionData::default());
    assert_eq!(removed, [(n.alice, n.arrived)]);
}

/// A row another request moved keeps its entry, unless this request was asked
/// to sign the session out.
#[test]
fn only_a_sign_out_follows_a_row_that_went_elsewhere() {
    let n = names();
    let mut known = ledger(Some((n.alice, n.arrived)), &[]);
    let guest = SessionData::default();
    assert_eq!(known.settle(RowFate::Elsewhere, &guest), []);
    known.sign_out();
    assert_eq!(
        known.settle(RowFate::Elsewhere, &guest),
        [(n.alice, n.arrived)]
    );
    assert_eq!(known.settle(RowFate::Kept, &guest), []);
}

#[test]
fn a_session_let_go_keeps_nothing_but_its_own_entries_to_remove() {
    let n = names();
    let mut known = ledger(Some((n.alice, n.arrived)), &[(n.alice, n.new)]);
    known.forget_stored();
    known.sign_out();
    let removed = known.settle(RowFate::Elsewhere, &SessionData::default());
    assert_eq!(removed, [(n.alice, n.new)]);
}

#[test]
fn a_moved_or_ended_entry_is_known_no_more() {
    let n = names();
    let mut known = ledger(Some((n.alice, n.arrived)), &[]);
    known.moved(n.alice, &n.arrived, n.new);
    assert_eq!(known.all(), [(n.alice, n.new)]);
    known.drop_entry(&(n.alice, n.new));
    assert_eq!(known.held_for(&n.alice), None);
}

/// The entry an impersonation was begun on is moved once the row stands: the
/// request ends it neither before nor after, unless the session does not stand.
#[test]
fn the_entry_an_impersonation_was_begun_on_goes_only_with_the_impersonation() {
    let n = names();
    let mut left = signed_in(n.bob);
    left.auth_state
        .set_impersonator(n.alice, Timestamp::UNIX_EPOCH);
    let own = (n.alice, n.arrived);
    let anchor = anchor_of(&left).expect("an impersonation");
    let known = ledger(Some(own), &[anchor, (n.bob, n.new)]);

    assert_eq!(known.began_on(&left), Some(own));
    assert_eq!(known.of_others(&n.bob, &left), []);
    assert_eq!(known.settle(RowFate::Stands(n.new), &left), []);
    assert!(known.settle(RowFate::Retired, &left).contains(&own));
    assert!(!known.settle(RowFate::Kept, &left).contains(&own));

    // A later request of the impersonation began nothing.
    let later = EntryLedger::of(entries_left(&left, n.arrived), None);
    assert_eq!(later.began_on(&left), None);
}

/// The limit of `max` sessions for a sign-in that began while `stood_before`
/// stood, when it takes over the place of one of them.
fn limit(max: usize, stood_before: Option<&[SessionKey]>) -> SessionLimit {
    SessionLimit {
        user: names().alice,
        max,
        replaced: None,
        stood_before: stood_before.map(<[SessionKey]>::to_vec),
        metrics: MetricSinks::noop(),
    }
}

/// Four sessions of one user, in the order the registry lists them.
fn four() -> [SessionKey; 4] {
    let rng = MockRng::new(9);
    [(); 4].map(|()| SessionKey::of(&SessionId::new(&rng)))
}

#[test]
fn a_login_ends_the_oldest_over_the_limit() {
    let [a, b, c, d] = four();
    let login = limit(2, None);
    assert_eq!(login.over(&d, &[a, b, c, d]), Some(vec![a, b]));
    // What came after it is held to the limit by its own finish.
    assert_eq!(login.over(&c, &[a, b, c, d]), Some(vec![a]));
    assert_eq!(login.over(&a, &[a, b, c, d]), Some(vec![]));
    assert_eq!(login.over(&d, &[a, b, c]), None, "it stands no more");
}

/// It counts the sessions that stood when it began, wherever they stand, and
/// ends neither itself nor the newest.
#[test]
fn a_sign_in_that_keeps_its_place_ends_what_stood_before_it() {
    let [a, b, c, d] = four();
    let stood = [a, b, c, d];
    assert_eq!(limit(2, Some(&stood)).over(&a, &stood), Some(vec![b, c]));
    assert_eq!(limit(1, Some(&stood)).over(&a, &stood), Some(vec![b, c]));
    assert_eq!(limit(3, Some(&stood)).over(&d, &stood), Some(vec![a]));
}

/// A session that came since is left, and does not make the sign-in lose its
/// own.
#[test]
fn a_sign_in_that_keeps_its_place_leaves_what_came_since() {
    let [a, b, c, d] = four();
    let kept = limit(1, Some(&[a, b]));
    assert_eq!(kept.over(&a, &[a, b, c, d]), Some(vec![b]));
    assert_eq!(kept.over(&a, &[a, c, d]), Some(vec![]));
    assert!(!kept.filled_after(&a, &[a, b, c, d]));
    assert!(limit(1, None).filled_after(&a, &[a, b]));
}

/// Of any sign-ins that finish at once the newest is left, in whatever order
/// each reads the list and ends the others.
#[test]
fn sign_ins_that_finish_at_once_leave_one_session() {
    let [a, b, _, _] = four();
    for (first, second) in [
        // An impersonation begun on `a` beside a login.
        (limit(1, Some(&[a])), limit(1, None)),
        // Two logins that went on as impersonations.
        (limit(1, Some(&[])), limit(1, Some(&[]))),
    ] {
        let both = [a, b];
        let ends = [first.over(&a, &both), second.over(&b, &both)];
        assert_eq!(ends, [Some(vec![]), Some(vec![a])]);
    }
}

/// With no finish to dispose of them, the entries of a sign-in that was given
/// up are the session's no more, and are named until they have ended.
#[test]
fn the_entries_of_a_sign_in_given_up_are_in_doubt() {
    let n = names();
    let mut known = ledger(Some((n.alice, n.arrived)), &[(n.alice, n.new)]);
    assert_eq!(known.in_doubt(), []);
    known.give_up();
    assert_eq!(known.held_for(&n.alice), None);
    assert_eq!(known.in_doubt(), [(n.alice, n.new), (n.alice, n.arrived)]);
    known.drop_entry(&(n.alice, n.new));
    assert_eq!(known.in_doubt(), [(n.alice, n.arrived)]);
}
