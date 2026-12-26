//! `AuthnServiceBuilder::with_argon2_cost` takes a cost, so the facade names
//! the cost and what it is refused with.
#![cfg(feature = "testing")]

use axess::authn::{Argon2Cost, Argon2CostError, AuthnService};
use axess::testing::{MockClock, MockFactorStore, MockIdentityStore};

#[test]
fn a_service_takes_an_argon2_cost_named_through_the_facade() {
    let cost = Argon2Cost::new(64 * 1024, 3, 1).expect("a cost above the floor");
    let clock = MockClock::at_reference();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let builder = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .with_argon2_cost(cost);
    assert_eq!(builder.argon2_cost(), cost);
    assert!(cost.is_at_least(Argon2Cost::default()));

    assert_eq!(Argon2Cost::new(8, 1, 1), Err(Argon2CostError::BelowFloor));
}
