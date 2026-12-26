//! The walks that take minutes each: three requests, in the orders that leave
//! a request that could go on at most twice before they must; a sign-in given
//! up at any of its steps beside another request; and a sign-in one of whose
//! calls to the store, the registry or the audit log fails, beside another
//! request.
//!
//! They need no server. `scripts/walk-session-orders.sh` runs them, optimised,
//! and `scripts/check-live-stores.sh`, which runs the other ignored tests,
//! leaves them out by the name of this module. Run them after a change of the
//! session layer's finish, of the login's claim or of the registry's part in
//! either.

use super::site::Held;
use super::steps::At;
use super::walk::Room;
use super::world::Start;
use super::{failing_beside, given_up_beside, three};

/// One test per start and holder of the registry, as `from_every_start` makes.
macro_rules! wide_from_every_start {
    ($walk:ident => $($name:ident $start:ident $held:ident;)*) => {
        $(#[test]
        #[ignore = "walks for minutes; scripts/walk-session-orders.sh runs it"]
        fn $name() {
            $walk(stringify!($name), Start::$start, Held::$held);
        })*
    };
    ($walk:ident, $more:expr => $($name:ident $start:ident $held:ident;)*) => {
        $(#[test]
        #[ignore = "walks for minutes; scripts/walk-session-orders.sh runs it"]
        fn $name() {
            $walk(stringify!($name), Start::$start, Held::$held, $more);
        })*
    };
}

wide_from_every_start! { given_up_beside =>
    given_up_beside_another_guest_by_both Guest ByBoth;
    given_up_beside_another_guest_by_service Guest ByService;
    given_up_beside_another_begun_by_both Begun ByBoth;
    given_up_beside_another_begun_by_service Begun ByService;
    given_up_beside_another_begun_over_alice_by_both BegunOverAlice ByBoth;
    given_up_beside_another_begun_over_alice_by_service BegunOverAlice ByService;
    given_up_beside_another_begun_over_bob_by_both BegunOverBob ByBoth;
    given_up_beside_another_begun_over_bob_by_service BegunOverBob ByService;
    given_up_beside_another_alice_by_both Alice ByBoth;
    given_up_beside_another_alice_by_service Alice ByService;
    given_up_beside_another_bob_by_both Bob ByBoth;
    given_up_beside_another_bob_by_service Bob ByService;
    given_up_beside_another_step_up_by_both StepUp ByBoth;
    given_up_beside_another_step_up_by_service StepUp ByService;
    given_up_beside_another_signing_up_by_both SigningUp ByBoth;
    given_up_beside_another_signing_up_by_service SigningUp ByService;
}

wide_from_every_start! { failing_beside, At::Store =>
    store_failing_beside_another_guest_by_both Guest ByBoth;
    store_failing_beside_another_guest_by_service Guest ByService;
    store_failing_beside_another_begun_by_both Begun ByBoth;
    store_failing_beside_another_begun_by_service Begun ByService;
    store_failing_beside_another_begun_over_alice_by_both BegunOverAlice ByBoth;
    store_failing_beside_another_begun_over_alice_by_service BegunOverAlice ByService;
    store_failing_beside_another_begun_over_bob_by_both BegunOverBob ByBoth;
    store_failing_beside_another_begun_over_bob_by_service BegunOverBob ByService;
    store_failing_beside_another_alice_by_both Alice ByBoth;
    store_failing_beside_another_alice_by_service Alice ByService;
    store_failing_beside_another_bob_by_both Bob ByBoth;
    store_failing_beside_another_bob_by_service Bob ByService;
    store_failing_beside_another_step_up_by_both StepUp ByBoth;
    store_failing_beside_another_step_up_by_service StepUp ByService;
    store_failing_beside_another_signing_up_by_both SigningUp ByBoth;
    store_failing_beside_another_signing_up_by_service SigningUp ByService;
}

wide_from_every_start! { failing_beside, At::Registry =>
    registry_failing_beside_another_guest_by_both Guest ByBoth;
    registry_failing_beside_another_guest_by_service Guest ByService;
    registry_failing_beside_another_begun_by_both Begun ByBoth;
    registry_failing_beside_another_begun_by_service Begun ByService;
    registry_failing_beside_another_begun_over_alice_by_both BegunOverAlice ByBoth;
    registry_failing_beside_another_begun_over_alice_by_service BegunOverAlice ByService;
    registry_failing_beside_another_begun_over_bob_by_both BegunOverBob ByBoth;
    registry_failing_beside_another_begun_over_bob_by_service BegunOverBob ByService;
    registry_failing_beside_another_alice_by_both Alice ByBoth;
    registry_failing_beside_another_alice_by_service Alice ByService;
    registry_failing_beside_another_bob_by_both Bob ByBoth;
    registry_failing_beside_another_bob_by_service Bob ByService;
    registry_failing_beside_another_step_up_by_both StepUp ByBoth;
    registry_failing_beside_another_step_up_by_service StepUp ByService;
    registry_failing_beside_another_signing_up_by_both SigningUp ByBoth;
    registry_failing_beside_another_signing_up_by_service SigningUp ByService;
}

wide_from_every_start! { failing_beside, At::Audit =>
    audit_failing_beside_another_guest_by_both Guest ByBoth;
    audit_failing_beside_another_guest_by_service Guest ByService;
    audit_failing_beside_another_begun_by_both Begun ByBoth;
    audit_failing_beside_another_begun_by_service Begun ByService;
    audit_failing_beside_another_begun_over_alice_by_both BegunOverAlice ByBoth;
    audit_failing_beside_another_begun_over_alice_by_service BegunOverAlice ByService;
    audit_failing_beside_another_begun_over_bob_by_both BegunOverBob ByBoth;
    audit_failing_beside_another_begun_over_bob_by_service BegunOverBob ByService;
    audit_failing_beside_another_alice_by_both Alice ByBoth;
    audit_failing_beside_another_alice_by_service Alice ByService;
    audit_failing_beside_another_bob_by_both Bob ByBoth;
    audit_failing_beside_another_bob_by_service Bob ByService;
    audit_failing_beside_another_step_up_by_both StepUp ByBoth;
    audit_failing_beside_another_step_up_by_service StepUp ByService;
    audit_failing_beside_another_signing_up_by_both SigningUp ByBoth;
    audit_failing_beside_another_signing_up_by_service SigningUp ByService;
}

wide_from_every_start! { three, Room::Open =>
    three_in_the_open_guest_by_both Guest ByBoth;
    three_in_the_open_guest_by_service Guest ByService;
    three_in_the_open_begun_by_both Begun ByBoth;
    three_in_the_open_begun_by_service Begun ByService;
    three_in_the_open_begun_over_alice_by_both BegunOverAlice ByBoth;
    three_in_the_open_begun_over_alice_by_service BegunOverAlice ByService;
    three_in_the_open_begun_over_bob_by_both BegunOverBob ByBoth;
    three_in_the_open_begun_over_bob_by_service BegunOverBob ByService;
    three_in_the_open_alice_by_both Alice ByBoth;
    three_in_the_open_alice_by_service Alice ByService;
    three_in_the_open_bob_by_both Bob ByBoth;
    three_in_the_open_bob_by_service Bob ByService;
    three_in_the_open_step_up_by_both StepUp ByBoth;
    three_in_the_open_step_up_by_service StepUp ByService;
    three_in_the_open_signing_up_by_both SigningUp ByBoth;
    three_in_the_open_signing_up_by_service SigningUp ByService;
}

wide_from_every_start! { three, Room::One =>
    three_at_a_limit_of_one_guest_by_both Guest ByBoth;
    three_at_a_limit_of_one_guest_by_service Guest ByService;
    three_at_a_limit_of_one_begun_by_both Begun ByBoth;
    three_at_a_limit_of_one_begun_by_service Begun ByService;
    three_at_a_limit_of_one_begun_over_alice_by_both BegunOverAlice ByBoth;
    three_at_a_limit_of_one_begun_over_alice_by_service BegunOverAlice ByService;
    three_at_a_limit_of_one_begun_over_bob_by_both BegunOverBob ByBoth;
    three_at_a_limit_of_one_begun_over_bob_by_service BegunOverBob ByService;
    three_at_a_limit_of_one_alice_by_both Alice ByBoth;
    three_at_a_limit_of_one_alice_by_service Alice ByService;
    three_at_a_limit_of_one_bob_by_both Bob ByBoth;
    three_at_a_limit_of_one_bob_by_service Bob ByService;
    three_at_a_limit_of_one_step_up_by_both StepUp ByBoth;
    three_at_a_limit_of_one_step_up_by_service StepUp ByService;
    three_at_a_limit_of_one_signing_up_by_both SigningUp ByBoth;
    three_at_a_limit_of_one_signing_up_by_service SigningUp ByService;
}

wide_from_every_start! { three, Room::Two =>
    three_at_a_limit_of_two_guest_by_both Guest ByBoth;
    three_at_a_limit_of_two_guest_by_service Guest ByService;
    three_at_a_limit_of_two_begun_by_both Begun ByBoth;
    three_at_a_limit_of_two_begun_by_service Begun ByService;
    three_at_a_limit_of_two_begun_over_alice_by_both BegunOverAlice ByBoth;
    three_at_a_limit_of_two_begun_over_alice_by_service BegunOverAlice ByService;
    three_at_a_limit_of_two_begun_over_bob_by_both BegunOverBob ByBoth;
    three_at_a_limit_of_two_begun_over_bob_by_service BegunOverBob ByService;
    three_at_a_limit_of_two_alice_by_both Alice ByBoth;
    three_at_a_limit_of_two_alice_by_service Alice ByService;
    three_at_a_limit_of_two_bob_by_both Bob ByBoth;
    three_at_a_limit_of_two_bob_by_service Bob ByService;
    three_at_a_limit_of_two_step_up_by_both StepUp ByBoth;
    three_at_a_limit_of_two_step_up_by_service StepUp ByService;
    three_at_a_limit_of_two_signing_up_by_both SigningUp ByBoth;
    three_at_a_limit_of_two_signing_up_by_service SigningUp ByService;
}

// A limit of one with another device signed in: not from a start where Alice
// is signed in, which the limit leaves no room beside.
wide_from_every_start! { three, Room::OneTaken =>
    three_with_the_one_taken_guest_by_both Guest ByBoth;
    three_with_the_one_taken_guest_by_service Guest ByService;
    three_with_the_one_taken_begun_by_both Begun ByBoth;
    three_with_the_one_taken_begun_by_service Begun ByService;
    three_with_the_one_taken_begun_over_bob_by_both BegunOverBob ByBoth;
    three_with_the_one_taken_begun_over_bob_by_service BegunOverBob ByService;
    three_with_the_one_taken_bob_by_both Bob ByBoth;
    three_with_the_one_taken_bob_by_service Bob ByService;
    three_with_the_one_taken_signing_up_by_both SigningUp ByBoth;
    three_with_the_one_taken_signing_up_by_service SigningUp ByService;
}
