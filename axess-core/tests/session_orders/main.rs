//! Every order in which two or three requests of one browser can cross, over
//! the in-memory stores. Each call to the session store, the registry and the
//! audit log is one step, the browser takes each answer at a step of its own,
//! and the walk takes the steps in every order.
//!
//! At the end of each order the same few statements hold: a browser that is
//! signed in has one row, one registry entry and one success row in the audit
//! log; one that is not has none of them; no entry stands without a row; and
//! no other device was signed out, but where the session limit or a request
//! asked for it.
//!
//! The tests of two requests, and of one sign-in troubled on its own, run
//! with the suite. The wide ones are in [`wide_walks`], and
//! `scripts/walk-session-orders.sh` runs them.

#![cfg(all(feature = "testing", feature = "memory", feature = "ldap"))]

mod doubles;
mod ledger;
mod people;
mod site;
mod statements;
mod statements_tests;
mod steps;
mod walk;
mod wide_walks;
mod world;

use ledger::Person;
use site::{Act, Held};
use steps::{At, Grant};
use walk::{Group, Room, Scenario};
use world::{Start, Trouble};

const FORM: Act = Act::Form { right: true };
const WRONG_FORM: Act = Act::Form { right: false };
const KICK: Act = Act::Kick(Person::Alice);

/// What a browser at `start` may send, or have done to it, that no other
/// start knows.
fn own_acts(start: Start) -> Vec<Act> {
    match start {
        Start::Guest => vec![Act::Begin, Act::SignUp],
        Start::Alice => vec![KICK, Act::CutOff, Act::SignUp],
        Start::Bob => vec![],
        Start::Begun | Start::BegunOverAlice | Start::BegunOverBob => {
            vec![Act::Step { right: true }, Act::Step { right: false }, KICK]
        }
        Start::StepUp => vec![
            Act::StepUp { right: true },
            Act::StepUp { right: false },
            KICK,
            Act::CutOff,
        ],
        Start::SigningUp => vec![Act::Complete, Act::SignUp, Act::Kick(Person::Carol)],
    }
}

fn acts(start: Start) -> Vec<Act> {
    let mut all = own_acts(start);
    all.extend([
        FORM,
        WRONG_FORM,
        Act::Rotate,
        Act::Logout,
        Act::Read,
        Act::Write,
    ]);
    all
}

/// The rooms that differ for a browser at `start` and requests that sign
/// somebody in or do not.
fn rooms(start: Start, signs_in: bool) -> Vec<Room> {
    if !signs_in {
        return vec![Room::Open];
    }
    let mut rooms = vec![Room::Open, Room::One, Room::Two];
    // A limit of one leaves no other device beside a session of Alice's.
    if !matches!(start, Start::Alice | Start::StepUp | Start::BegunOverAlice) {
        rooms.push(Room::OneTaken);
    }
    rooms
}

/// Every pair of requests that are sent from `start`.
fn two(name: &'static str, start: Start, held: Held) {
    let mut group = Group::new(name);
    let acts = acts(start);
    for (at, one) in acts.iter().enumerate() {
        for two in &acts[at..] {
            for room in rooms(start, one.registers() || two.registers()) {
                group.walk(&Scenario {
                    start,
                    held,
                    room,
                    acts: vec![*one, *two],
                    trouble: Trouble::None,
                    switches: None,
                });
            }
        }
    }
    group.finish();
}

/// Every three requests sent from `start`, one of them a sign-in, in `room`,
/// in the orders that leave a request that could go on at most twice before
/// they must.
fn three(name: &'static str, start: Start, held: Held, room: Room) {
    let mut group = Group::new(name);
    let acts = acts(start);
    for (at, one) in acts.iter().enumerate() {
        for (next, two) in acts.iter().enumerate().skip(at) {
            for three in &acts[next..] {
                if ![one, two, three].iter().any(|act| act.registers()) {
                    continue;
                }
                group.walk(&Scenario {
                    start,
                    held,
                    room,
                    acts: vec![*one, *two, *three],
                    trouble: Trouble::None,
                    switches: Some(2),
                });
            }
        }
    }
    group.finish();
}

/// One sign-in from `start` that is given up at any of its steps, or whose
/// calls go wrong, alone and beside each of `others`.
fn troubled(name: &'static str, start: Start, held: Held, troubles: &[Trouble], others: &[Act]) {
    let mut group = Group::new(name);
    let signs_in = acts(start).into_iter().filter(|act| act.registers());
    for one in signs_in {
        let alone = std::iter::once(vec![one]);
        let beside = others.iter().map(|other| vec![one, *other]);
        for acts in alone.chain(beside) {
            for trouble in troubles {
                group.walk(&Scenario {
                    start,
                    held,
                    room: Room::Open,
                    acts: acts.clone(),
                    trouble: *trouble,
                    switches: None,
                });
            }
        }
    }
    group.finish();
}

/// How a call at `at` can go wrong.
fn faults(at: At) -> Vec<Trouble> {
    let mut grants = vec![Grant::Refused, Grant::AnswerLost];
    if at == At::Store {
        grants.push(Grant::RowLost);
    }
    grants
        .into_iter()
        .map(|grant| Trouble::At(at, grant))
        .collect()
}

/// A sign-in given up at any of its steps, or any one of whose calls goes
/// wrong, alone.
fn troubled_alone(name: &'static str, start: Start, held: Held) {
    let mut troubles = vec![Trouble::GivenUp];
    for at in [At::Store, At::Registry, At::Audit] {
        troubles.extend(faults(at));
    }
    troubled(name, start, held, &troubles, &[]);
}

/// A sign-in given up at any of its steps, beside another request.
fn given_up_beside(name: &'static str, start: Start, held: Held) {
    troubled(name, start, held, &[Trouble::GivenUp], &acts(start));
}

/// A sign-in one of whose calls to `at` goes wrong, beside another request.
fn failing_beside(name: &'static str, start: Start, held: Held, at: At) {
    troubled(name, start, held, &faults(at), &acts(start));
}

/// One test per start and holder of the registry: `walk(name, start, held)`,
/// or `walk(name, start, held, more)`.
macro_rules! from_every_start {
    ($walk:ident => $($name:ident $start:ident $held:ident;)*) => {
        $(#[test]
        fn $name() {
            $walk(stringify!($name), Start::$start, Held::$held);
        })*
    };
    ($walk:ident, $more:expr => $($name:ident $start:ident $held:ident;)*) => {
        $(#[test]
        fn $name() {
            $walk(stringify!($name), Start::$start, Held::$held, $more);
        })*
    };
}

from_every_start! { two =>
    two_guest_by_both Guest ByBoth;
    two_guest_by_service Guest ByService;
    two_begun_by_both Begun ByBoth;
    two_begun_by_service Begun ByService;
    two_begun_over_alice_by_both BegunOverAlice ByBoth;
    two_begun_over_alice_by_service BegunOverAlice ByService;
    two_begun_over_bob_by_both BegunOverBob ByBoth;
    two_begun_over_bob_by_service BegunOverBob ByService;
    two_alice_by_both Alice ByBoth;
    two_alice_by_service Alice ByService;
    two_bob_by_both Bob ByBoth;
    two_bob_by_service Bob ByService;
    two_step_up_by_both StepUp ByBoth;
    two_step_up_by_service StepUp ByService;
    two_signing_up_by_both SigningUp ByBoth;
    two_signing_up_by_service SigningUp ByService;
}

from_every_start! { troubled_alone =>
    troubled_alone_guest_by_both Guest ByBoth;
    troubled_alone_guest_by_service Guest ByService;
    troubled_alone_begun_by_both Begun ByBoth;
    troubled_alone_begun_by_service Begun ByService;
    troubled_alone_begun_over_alice_by_both BegunOverAlice ByBoth;
    troubled_alone_begun_over_alice_by_service BegunOverAlice ByService;
    troubled_alone_begun_over_bob_by_both BegunOverBob ByBoth;
    troubled_alone_begun_over_bob_by_service BegunOverBob ByService;
    troubled_alone_alice_by_both Alice ByBoth;
    troubled_alone_alice_by_service Alice ByService;
    troubled_alone_bob_by_both Bob ByBoth;
    troubled_alone_bob_by_service Bob ByService;
    troubled_alone_step_up_by_both StepUp ByBoth;
    troubled_alone_step_up_by_service StepUp ByService;
    troubled_alone_signing_up_by_both SigningUp ByBoth;
    troubled_alone_signing_up_by_service SigningUp ByService;
}
