//! DPoP proofs checked against a shared replay store: one acceptance per
//! proof, refusals that record nothing, a store that cannot answer, and the
//! in-process cache used as such a store.

use super::*;
use axess_clock::testing::MockClock;
use std::sync::Arc;

const HTU: &str = "https://api.example.com/resource";

fn cache(clock: &MockClock) -> MemoryJtiCache {
    MemoryJtiCache::new().with_clock(Arc::new(clock.clone()))
}

/// A proof for `HTU` signed at `iat` with the given `jti` bytes.
fn proof(iat: i64, jti: u8) -> String {
    let key = crate::oauth::DpopKey::p256_of_seed([3; 32].into());
    super::super::super::dpop::generate_dpop_proof(&key, "GET", HTU, None, iat, [jti; 16])
        .expect("a proof")
        .proof_jwt
}

fn request(jwt: &str) -> DpopProofRequest<'_> {
    DpopProofRequest {
        proof_jwt: jwt,
        htm: "GET",
        htu: HTU,
        access_token: None,
        max_iat_skew: Duration::from_secs(60),
        algorithms: crate::oauth::DpopAlgorithms::default(),
    }
}

#[tokio::test]
async fn a_proof_is_accepted_once_by_a_shared_store() {
    let clock = MockClock::at_reference();
    let now = MockClock::reference_time();
    let store = cache(&clock);
    let jwt = proof(now.unix_seconds(), 1);
    assert!(
        verify_dpop_proof_with_store(request(&jwt), now, &store)
            .await
            .is_ok()
    );
    let replay = verify_dpop_proof_with_store(request(&jwt), now, &store).await;
    let text = replay.expect_err("a replay is refused").to_string();
    assert!(text.contains("replayed"), "{text}");
    // Another proof is accepted.
    let other = proof(now.unix_seconds(), 2);
    assert!(
        verify_dpop_proof_with_store(request(&other), now, &store)
            .await
            .is_ok()
    );
}

/// A proof that fails a check records nothing: the same `jti` on a proof
/// that passes is still accepted.
#[tokio::test]
async fn a_refused_proof_records_nothing() {
    let clock = MockClock::at_reference();
    let now = MockClock::reference_time();
    let store = cache(&clock);
    let jwt = proof(now.unix_seconds(), 7);
    let wrong_method = DpopProofRequest {
        htm: "POST",
        ..request(&jwt)
    };
    assert!(
        verify_dpop_proof_with_store(wrong_method, now, &store)
            .await
            .is_err()
    );
    assert!(
        verify_dpop_proof_with_store(request(&jwt), now, &store)
            .await
            .is_ok()
    );
}

struct Down;

impl JtiReplayStore for Down {
    async fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> Result<(), JtiReplayError> {
        Err(JtiReplayError::Backend(format!(
            "unreachable: {} bytes for {ttl:?}",
            sender.len() + jti.len()
        )))
    }
}

/// A store that cannot answer refuses the proof.
#[tokio::test]
async fn a_store_that_cannot_answer_refuses_the_proof() {
    let now = MockClock::reference_time();
    let jwt = proof(now.unix_seconds(), 9);
    let refused = verify_dpop_proof_with_store(request(&jwt), now, &Down).await;
    let text = refused.expect_err("fails closed").to_string();
    assert!(text.contains("could not answer"), "{text}");
}

/// A request prints neither the proof nor the access token.
#[test]
fn a_request_prints_no_credential() {
    let request = DpopProofRequest {
        access_token: Some("secret-access-token"),
        ..request("header.payload.signature")
    };
    let text = format!("{request:?}");
    assert!(!text.contains("secret-access-token"), "{text}");
    assert!(!text.contains("header.payload"), "{text}");
    assert!(text.contains("GET") && text.contains(HTU), "{text}");
    assert!(format!("{:?}", self::request("p")).contains("access_token: None"));
    let method = format!("PATCH\u{202E}{}", "X".repeat(500));
    let text = format!(
        "{:?}",
        DpopProofRequest {
            htm: &method,
            ..self::request("p")
        }
    );
    assert!(
        !text.contains(&"X".repeat(64)) && text.contains("\\u{202e}"),
        "{text}"
    );
}

/// What the shared store is handed: the `jti` with the verifier's
/// namespace and the proof's key as its sender, for the span over which
/// the proof stays acceptable (twice the skew and a second).
#[tokio::test]
async fn the_record_names_the_verifier_and_the_key_and_lasts_the_window() {
    #[derive(Default)]
    struct Seen(Mutex<Vec<(String, Duration)>>);
    impl JtiReplayStore for Seen {
        async fn check_and_record(
            &self,
            sender: &str,
            jti: &str,
            ttl: Duration,
        ) -> Result<(), JtiReplayError> {
            self.0.lock().unwrap().push((format!("{sender}{jti}"), ttl));
            Ok(())
        }
    }
    let now = MockClock::reference_time();
    let store = Seen::default();
    let verified =
        verify_dpop_proof_with_store(request(&proof(now.unix_seconds(), 4)), now, &store)
            .await
            .expect("a sound proof");
    let seen = store.0.lock().unwrap();
    let [(record, ttl)] = seen.as_slice() else {
        panic!("one record, got {seen:?}");
    };
    let jti = record
        .strip_prefix(&format!("axess.dpop:{}:", verified.thumbprint))
        .expect("namespace and key first");
    assert!(!jti.is_empty() && !jti.contains(':'), "{jti}");
    assert_eq!(*ttl, Duration::from_secs(121));
}

/// A cache at its capacity cannot record: that is a store that could
/// not answer, and is never reported as a replay.
#[tokio::test]
async fn a_full_memory_cache_is_a_store_fault_and_not_a_replay() {
    let clock = MockClock::at_reference();
    let store = cache(&clock).with_capacity(1);
    let ttl = Duration::from_secs(30);
    assert!(store.check_and_record("s:", "a", ttl).await.is_ok());
    assert!(matches!(
        store.check_and_record("s:", "b", ttl).await,
        Err(JtiReplayError::Backend(_))
    ));
    assert!(matches!(
        store.check_and_record("s:", "a", ttl).await,
        Err(JtiReplayError::AlreadyUsed(_))
    ));
    let now = MockClock::reference_time();
    let refused =
        verify_dpop_proof_with_store(request(&proof(now.unix_seconds(), 5)), now, &store).await;
    let text = refused.expect_err("a full cache refuses").to_string();
    assert!(text.contains("could not answer"), "{text}");
}

/// As a replay store the cache keeps an entry for its `ttl` on its own
/// clock and forgets it after.
#[tokio::test]
async fn the_memory_cache_keeps_an_entry_for_its_ttl() {
    let clock = MockClock::at_reference();
    let store = cache(&clock);
    let ttl = Duration::from_secs(30);
    assert!(store.check_and_record("s:", "a", ttl).await.is_ok());
    assert!(matches!(
        store.check_and_record("s:", "a", ttl).await,
        Err(JtiReplayError::AlreadyUsed(_))
    ));
    clock.advance_secs(29);
    assert!(store.check_and_record("s:", "a", ttl).await.is_err());
    clock.advance_secs(1);
    assert!(store.check_and_record("s:", "a", ttl).await.is_ok());
}
