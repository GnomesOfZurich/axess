//! Proofs over P-384 (`ES384`), the set of algorithms a verifier accepts,
//! and proofs whose key is on another curve than their `alg` names.

use super::*;
use crate::oauth::types::{DpopAlgorithm, DpopAlgorithms, DpopKey};
use axess_clock::testing::MockClock;
use axess_rng::testing::MockRng;
use jsonwebtoken::{Algorithm, EncodingKey};

const HTU: &str = "https://rs.example/resource";

/// A proof the client half signs with `key`, for a `GET` of [`HTU`] at `now`.
fn proof(key: &DpopKey, now: Timestamp) -> String {
    super::super::dpop::generate_dpop_proof(key, "GET", HTU, None, now.unix_seconds(), [7; 16])
        .expect("the client signs a proof")
        .proof_jwt
}

fn verify(
    proof: &str,
    algorithms: DpopAlgorithms,
    now: Timestamp,
) -> Result<DpopVerified, OAuthError> {
    verify_dpop_proof(
        DpopVerifyRequest {
            proof_jwt: proof,
            htm: "GET",
            htu: HTU,
            access_token: None,
            max_iat_skew: Duration::from_secs(60),
            jti_cache: &MemoryJtiCache::new(),
            algorithms,
        },
        now,
    )
}

/// A proof over `claims` whose header names `alg` and carries the public
/// key of `key`, signed by `key` under the algorithm of its own curve.
fn proof_naming(key: &DpopKey, alg: &str, now: Timestamp) -> String {
    use base64::Engine as _;
    let b64 = &URL_SAFE_NO_PAD;
    let jwk = key.public_key().expect("a public key").to_jwk();
    let header = serde_json::json!({ "alg": alg, "typ": "dpop+jwt", "jwk": jwk });
    let claims = serde_json::json!({
        "htm": "GET", "htu": HTU, "iat": now.unix_seconds(), "jti": "curve-1",
    });
    let signing_input = format!(
        "{}.{}",
        b64.encode(header.to_string()),
        b64.encode(claims.to_string())
    );
    let der = key.pkcs8_der().expect("the key as PKCS#8");
    let own = match key.algorithm() {
        DpopAlgorithm::Es256 => Algorithm::ES256,
        DpopAlgorithm::Es384 => Algorithm::ES384,
    };
    let signature = crate::jwt::sign(
        signing_input.as_bytes(),
        &EncodingKey::from_ec_der(&der),
        own,
    )
    .expect("signs");
    format!("{signing_input}.{signature}")
}

fn both() -> DpopAlgorithms {
    DpopAlgorithms::only(DpopAlgorithm::Es256).with(DpopAlgorithm::Es384)
}

#[test]
fn a_dpop_proof_signed_es384_verifies_when_the_verifier_names_es384() {
    let now = MockClock::reference_time();
    let key = DpopKey::generate_for(DpopAlgorithm::Es384, &MockRng::new(3));
    let proof = proof(&key, now);
    for algorithms in [both(), DpopAlgorithms::only(DpopAlgorithm::Es384)] {
        let verified = verify(&proof, algorithms, now).expect("an ES384 proof verifies");
        assert_eq!(verified.thumbprint, key.thumbprint().expect("a thumbprint"));
    }
}

#[test]
fn a_verifier_left_at_its_default_accepts_es256_and_refuses_es384() {
    let now = MockClock::reference_time();
    let p256 = DpopKey::generate_for(DpopAlgorithm::Es256, &MockRng::new(4));
    verify(&proof(&p256, now), DpopAlgorithms::default(), now).expect("ES256 verifies");

    let p384 = DpopKey::generate_for(DpopAlgorithm::Es384, &MockRng::new(5));
    let err = verify(&proof(&p384, now), DpopAlgorithms::default(), now)
        .expect_err("ES384 is not in the default set");
    assert!(
        format!("{err}").contains("`alg` must be one of ES256"),
        "{err}"
    );
}

#[test]
fn a_verifier_that_names_only_es384_refuses_es256() {
    let now = MockClock::reference_time();
    let p256 = DpopKey::generate_for(DpopAlgorithm::Es256, &MockRng::new(6));
    let err = verify(
        &proof(&p256, now),
        DpopAlgorithms::only(DpopAlgorithm::Es384),
        now,
    )
    .expect_err("ES256 is not in the set");
    assert!(
        format!("{err}").contains("`alg` must be one of ES384"),
        "{err}"
    );
}

#[test]
fn a_dpop_proof_whose_key_curve_differs_from_its_alg_is_refused() {
    let now = MockClock::reference_time();
    let p256 = DpopKey::generate_for(DpopAlgorithm::Es256, &MockRng::new(8));
    let p384 = DpopKey::generate_for(DpopAlgorithm::Es384, &MockRng::new(9));
    for (key, alg, crv) in [(&p256, "ES384", "P-256"), (&p384, "ES256", "P-384")] {
        let err = verify(&proof_naming(key, alg, now), both(), now)
            .expect_err("a key on another curve than the `alg` names");
        let text = format!("{err}");
        assert!(text.contains(crv) && text.contains(alg), "{text}");
    }
}

/// A verifier left at its default reads no P-384 key: a proof whose `alg`
/// is ES256 and whose `jwk` names P-384 is refused by that `crv`, before the
/// coordinates are read. Here the coordinates are no point and of the
/// wrong length, which a read would refuse with another error.
#[test]
fn a_key_on_another_curve_than_the_alg_is_refused_before_its_coordinates_are_read() {
    use base64::Engine as _;
    let now = MockClock::reference_time();
    let b64 = &URL_SAFE_NO_PAD;
    for coordinate in [b64.encode([0u8; 48]), b64.encode([1u8; 7])] {
        let header = serde_json::json!({
            "alg": "ES256", "typ": "dpop+jwt",
            "jwk": { "kty": "EC", "crv": "P-384", "x": coordinate, "y": coordinate },
        });
        let claims = serde_json::json!({
            "htm": "GET", "htu": HTU, "iat": now.unix_seconds(), "jti": "curve-2",
        });
        let proof = format!(
            "{}.{}.{}",
            b64.encode(header.to_string()),
            b64.encode(claims.to_string()),
            b64.encode([0u8; 64])
        );
        let err = verify(&proof, DpopAlgorithms::default(), now)
            .expect_err("a P-384 key under an ES256 `alg`");
        let text = format!("{err}");
        assert!(
            text.contains("is a P-384 key, and `alg` ES256 signs over P-256"),
            "{text}"
        );
    }
}

/// The thumbprint the verifier returns for a P-384 key is RFC 7638's over
/// that key's members, `crv` `P-384` among them, so it matches the `cnf.jkt`
/// an authorization server computes for the same key.
#[test]
fn the_thumbprint_of_a_p384_proof_is_the_rfc_7638_digest_of_its_jwk() {
    let now = MockClock::reference_time();
    let key = DpopKey::generate_for(DpopAlgorithm::Es384, &MockRng::new(10));
    let jwk = key.public_key().expect("a public key").to_jwk();
    let canonical = format!(
        r#"{{"crv":"P-384","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().expect("x"),
        jwk["y"].as_str().expect("y")
    );
    let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
    let verified = verify(&proof(&key, now), both(), now).expect("verifies");
    assert_eq!(verified.thumbprint, expected);
}

#[test]
fn the_challenge_names_each_algorithm_of_the_set() {
    assert_eq!(DpopAlgorithms::default().challenge_algs(), "ES256");
    assert_eq!(both().challenge_algs(), "ES384 ES256");
    assert_eq!(
        DpopAlgorithms::only(DpopAlgorithm::Es384).challenge_algs(),
        "ES384"
    );
}
