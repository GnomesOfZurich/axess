//! Which key can have signed under which algorithm: the pairing that
//! chooses the keys a token without a `kid` is tried against.

use super::*;
use serde_json::json;

/// Every algorithm a JWS header can name.
const ALL: [Algorithm; 12] = [
    Algorithm::HS256,
    Algorithm::HS384,
    Algorithm::HS512,
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

#[test]
fn a_key_signs_under_the_algorithms_of_its_type_and_curve_alone() {
    let ec = |curve: &str| json!({ "kty": "EC", "crv": curve, "x": "AQ", "y": "AQ" });
    for (jwk, signs) in [
        (json!({ "kty": "RSA", "n": "AQ", "e": "AQAB" }), &ALL[3..9]),
        (ec("P-256"), &[Algorithm::ES256]),
        (ec("P-384"), &[Algorithm::ES384]),
        (ec("P-521"), &[]),
        (
            json!({ "kty": "OKP", "crv": "Ed25519", "x": "AQ" }),
            &[Algorithm::EdDSA],
        ),
        (json!({ "kty": "OKP", "crv": "P-256", "x": "AQ" }), &[]),
        (json!({ "kty": "oct", "k": "AQ" }), &[]),
    ] {
        let key: Jwk = serde_json::from_value(jwk.clone()).expect("a JWK");
        let under: Vec<Algorithm> = ALL
            .into_iter()
            .filter(|alg| key_type_signs(&key, *alg))
            .collect();
        assert_eq!(under, signs, "{jwk}");
    }
}
