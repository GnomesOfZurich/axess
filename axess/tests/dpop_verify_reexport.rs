//! The facade names both halves of DPoP: a resource server checks the proof
//! a client signed without an internal crate.
#![cfg(all(feature = "oauth", feature = "testing"))]

use std::sync::Arc;
use std::time::Duration;

use axess::federation::oauth::{
    DpopAlgorithms, DpopJtiCache, DpopProofRequest, DpopVerified, DpopVerifyRequest,
    MemoryJtiCache, OAuthError, verify_dpop_proof, verify_dpop_proof_with_store,
};
use axess::{Clock, testing::MockClock};

const PROOF: &str = "not.a.proof";

#[test]
fn a_resource_server_checks_a_proof_through_the_facade() {
    let clock = MockClock::at_reference();
    let cache = MemoryJtiCache::new().with_clock(Arc::new(clock.clone()));
    let jti_cache: &dyn DpopJtiCache = &cache;
    let verified: Result<DpopVerified, OAuthError> = verify_dpop_proof(
        DpopVerifyRequest {
            proof_jwt: PROOF,
            htm: "GET",
            htu: "https://api.example.org/data",
            access_token: None,
            max_iat_skew: Duration::from_secs(60),
            jti_cache,
            algorithms: DpopAlgorithms::default(),
        },
        clock.now(),
    );
    assert!(verified.is_err());
}

#[cfg(feature = "memory")]
#[tokio::test]
async fn a_fleet_checks_a_proof_through_the_facade() {
    let clock = MockClock::at_reference();
    let store = axess::backends::memory::JtiReplayStore::new().with_clock(Arc::new(clock.clone()));
    let request = DpopProofRequest {
        proof_jwt: PROOF,
        htm: "GET",
        htu: "https://api.example.org/data",
        access_token: None,
        max_iat_skew: Duration::from_secs(60),
        algorithms: DpopAlgorithms::default(),
    };
    let verified = verify_dpop_proof_with_store(request, clock.now(), &store).await;
    assert!(verified.is_err());
}
