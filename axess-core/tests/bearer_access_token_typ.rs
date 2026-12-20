#![cfg(all(feature = "bearer", feature = "testing", feature = "local-idp"))]
//! Under the strict profile, a bearer issuer marked as issuing access tokens
//! accepts only an `at+jwt` token, so an ID token or any other `JWT`-typed
//! token of the same issuer is refused; a workload issuer, whose tokens carry
//! `JWT` or no `typ`, is left unset and still accepts them. The standard
//! profile names no `typ` and leaves every issuer as it was.

use std::sync::Arc;

use axess_clock::testing::{MockClock, Shift};
use axess_clock::{Clock, SignedDuration};
use axess_core::local_idp::MintClaims;
use axess_core::profile::SecurityProfile;
use axess_core::testing::local_idp::LocalIdpFixture;
use axess_factors::bearer::{BearerConfig, BearerIssuerConfig, validate_bearer_token};
use jsonwebtoken::Header;

const AUDIENCE: &str = "api.example";

/// The world's two issuers, an access-token issuer and a workload issuer,
/// and its clock.
struct World {
    clock: MockClock,
    access: LocalIdpFixture,
    workload: LocalIdpFixture,
}

impl World {
    fn new() -> Self {
        let clock = MockClock::at_reference();
        Self {
            access: LocalIdpFixture::new("https://idp.example").with_clock(clock.clone()),
            workload: LocalIdpFixture::new("https://workloads.example").with_clock(clock.clone()),
            clock,
        }
    }

    /// The bearer configuration of both issuers, under `profile`.
    fn config(&self, profile: SecurityProfile) -> BearerConfig {
        let trusted = |idp: &LocalIdpFixture| {
            BearerIssuerConfig::new(idp.issuer(), AUDIENCE, Arc::new(idp.jwks().clone()))
        };
        let base = BearerConfig::new(vec![
            trusted(&self.access).issues_access_tokens(),
            trusted(&self.workload),
        ])
        .with_clock(Arc::new(self.clock.clone()));
        profile.values().bearer_config(base)
    }

    /// A token of `idp` whose header carries `typ`, or none.
    fn token(&self, idp: &LocalIdpFixture, typ: Option<&str>) -> String {
        let now = self.clock.now();
        let claims = MintClaims::new("worker", now.plus(SignedDuration::hours(1)))
            .with_audience(AUDIENCE)
            .with_issued_at(now);
        let mut header = Header {
            typ: typ.map(str::to_owned),
            ..Header::default()
        };
        idp.mint_with_header_at(&claims, &mut header, now)
    }
}

fn accepted(config: &BearerConfig, token: &str) -> bool {
    matches!(
        validate_bearer_token(Some(&format!("Bearer {token}")), config),
        Ok(Some(_))
    )
}

#[test]
fn strict_refuses_a_jwt_typed_access_token_and_a_workload_token_still_validates() {
    let world = World::new();
    let config = world.config(SecurityProfile::Strict);
    let (access, workload) = (&world.access, &world.workload);

    assert!(accepted(&config, &world.token(access, Some("at+jwt"))));
    assert!(
        !accepted(&config, &world.token(access, Some("JWT"))),
        "a JWT-typed token of the access-token issuer is refused"
    );
    assert!(
        !accepted(&config, &world.token(access, None)),
        "an untyped token of the access-token issuer is refused"
    );
    assert!(accepted(&config, &world.token(workload, Some("JWT"))));
    assert!(accepted(&config, &world.token(workload, None)));
}

/// The profile's `typ` holds for an access-token issuer added after the
/// profile was applied, through `with_issuer` or `push_issuer`, as for one
/// present when it was; a workload issuer added after it still reads none.
#[test]
fn strict_requires_at_jwt_of_an_access_token_issuer_added_after_the_profile() {
    let world = World::new();
    let (access, workload) = (&world.access, &world.workload);
    let trusted = |idp: &LocalIdpFixture| {
        BearerIssuerConfig::new(idp.issuer(), AUDIENCE, Arc::new(idp.jwks().clone()))
    };
    let base = BearerConfig::new(vec![]).with_clock(Arc::new(world.clock.clone()));
    let mut pushed = SecurityProfile::Strict.values().bearer_config(base.clone());
    pushed.push_issuer(trusted(access).issues_access_tokens());
    pushed.push_issuer(trusted(workload));
    let chained = SecurityProfile::Strict
        .values()
        .bearer_config(base)
        .with_issuer(trusted(access).issues_access_tokens())
        .with_issuer(trusted(workload));
    for config in [&pushed, &chained] {
        assert_eq!(config.issuers()[0].expected_typ(), Some("at+jwt"));
        assert!(accepted(config, &world.token(access, Some("at+jwt"))));
        assert!(
            !accepted(config, &world.token(access, Some("JWT"))),
            "a JWT-typed token of an access-token issuer added later is refused"
        );
        assert!(
            !accepted(config, &world.token(access, None)),
            "an untyped token of an access-token issuer added later is refused"
        );
        assert!(accepted(config, &world.token(workload, Some("JWT"))));
        assert!(accepted(config, &world.token(workload, None)));
    }
}

#[test]
fn standard_leaves_every_issuer_reading_no_typ() {
    let world = World::new();
    let config = world.config(SecurityProfile::Standard);
    assert!(config.issuers().iter().all(|i| i.expected_typ().is_none()));
    assert!(accepted(&config, &world.token(&world.access, Some("JWT"))));
    assert!(accepted(&config, &world.token(&world.workload, None)));
}
