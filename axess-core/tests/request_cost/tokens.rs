//! A token checked against a key set already at hand.

use std::sync::Arc;

use axess_clock::testing::{MockClock, Shift};
use axess_clock::{Clock, SignedDuration};
use axess_core::local_idp::MintClaims;
use axess_core::testing::local_idp::LocalIdpFixture;
use axess_factors::bearer::{BearerConfig, BearerIssuerConfig, validate_bearer_token};
use axess_factors::jwt::verifier::JwtVerifier;

use crate::client::runtime;
use crate::count::{RUNS, cost_of};

const AUDIENCE: &str = "example-api";

fn issuer() -> (MockClock, LocalIdpFixture, String) {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://idp.example.org").with_clock(clock.clone());
    let now = clock.now();
    let claims = MintClaims::new("worker", now.plus(SignedDuration::hours(1)))
        .with_audience(AUDIENCE)
        .with_issued_at(now);
    let token = idp.mint_at(&claims, now);
    (clock, idp, token)
}

#[test]
fn a_token_check_with_a_warm_key_set() {
    let (clock, idp, token) = issuer();
    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_issuer(idp.issuer())
        .with_audience(AUDIENCE)
        .with_clock(Arc::new(clock));
    let once = || async {
        let claims = verifier.verify::<serde_json::Value>(&token).await;
        assert_eq!(
            claims.expect("a valid token").sub.as_deref(),
            Some("worker")
        );
    };
    let runtime = runtime();
    runtime.block_on(once());
    cost_of(
        &runtime,
        std::iter::repeat_with(once).take(RUNS as usize).collect(),
    )
    .at_most("a token check, warm key set", 44, 4_100);
}

#[test]
fn a_bearer_check_with_a_warm_key_set() {
    let (clock, idp, token) = issuer();
    let issuer = BearerIssuerConfig::new(idp.issuer(), AUDIENCE, Arc::new(idp.jwks().clone()));
    let config = BearerConfig::new(vec![issuer]).with_clock(Arc::new(clock));
    let header = format!("Bearer {token}");
    let once = || async {
        assert!(matches!(
            validate_bearer_token(Some(&header), &config),
            Ok(Some(_))
        ));
    };
    let runtime = runtime();
    runtime.block_on(once());
    cost_of(
        &runtime,
        std::iter::repeat_with(once).take(RUNS as usize).collect(),
    )
    .at_most("a bearer check, warm key set", 56, 4_400);
}
