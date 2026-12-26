//! Proofs over P-384: both shapes take `ES384` over a P-384 key at
//! registration and under the stored key, and the app shape as a request
//! proof; and a key of one curve verifies no proof whose `alg` names the
//! other.

use super::*;
use crate::key_proof::testing::SoftwareKey;
use jsonwebtoken::{Algorithm, EncodingKey};
use p384::elliptic_curve::sec1::ToSec1Point as _;
use p384::pkcs8::EncodePrivateKey as _;
use serde_json::json;

const TARGET: ProofTarget<'static> = ProofTarget {
    method: "POST",
    url: "https://app.example/axess/device-key",
};
const CHALLENGE: &str = "challenge-0384";

/// A P-384 key from a fixed scalar, its public JWK, and a signer for it,
/// written here with `p384` itself so the proofs do not depend on the code
/// under test.
struct P384 {
    secret: p384::SecretKey,
}

impl P384 {
    fn new(byte: u8) -> Self {
        Self {
            secret: p384::SecretKey::from_slice(&[byte; 48]).expect("a scalar below the order"),
        }
    }

    fn jwk(&self) -> serde_json::Value {
        let point = self.secret.public_key().to_sec1_point(false);
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        json!({
            "kty": "EC", "crv": "P-384",
            "x": b64.encode(point.x().expect("x")),
            "y": b64.encode(point.y().expect("y")),
        })
    }

    /// `header` and `claims` signed as a compact JWS with `ES384`.
    fn sign(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let input = format!(
            "{}.{}",
            b64.encode(header.to_string()),
            b64.encode(claims.to_string())
        );
        let der = self.secret.to_pkcs8_der().expect("PKCS#8");
        let signature = crate::jwt::sign(
            input.as_bytes(),
            &EncodingKey::from_ec_der(der.as_bytes()),
            Algorithm::ES384,
        )
        .expect("signs");
        format!("{input}.{signature}")
    }

    /// A browser-shaped proof over the challenge, carrying the key when
    /// `with_key` is set.
    fn browser_proof(&self, alg: &str, with_key: bool) -> String {
        let mut header = json!({ "alg": alg, "typ": browser_draft::PROOF_TYP });
        let mut claims = json!({ (browser_draft::PROOF_CHALLENGE_CLAIM): CHALLENGE });
        if with_key {
            let holder = match browser_draft::PROOF_KEY_PLACE {
                browser_draft::KeyPlace::Header => &mut header,
                browser_draft::KeyPlace::Claims => &mut claims,
            };
            holder[browser_draft::PROOF_KEY_MEMBER] = self.jwk();
        }
        self.sign(&header, &claims)
    }

    /// An app-shaped proof over the challenge, carrying the key when
    /// `with_key` is set.
    fn app_proof(&self, alg: &str, with_key: bool) -> String {
        let mut header = json!({ "alg": alg, "typ": APP_PROOF_TYP });
        if with_key {
            header["jwk"] = self.jwk();
        }
        let claims = json!({ "htm": TARGET.method, "htu": TARGET.url, "nonce": CHALLENGE });
        self.sign(&header, &claims)
    }
}

fn verify(
    jws: &str,
    shape: KeyProofShape,
    key: ProofKey<'_>,
) -> Result<VerifiedKeyProof, KeyProofError> {
    verify_key_proof(KeyProofRequest {
        jws,
        shape,
        target: TARGET,
        challenge: CHALLENGE,
        key,
    })
}

#[test]
fn an_app_shape_proof_signed_es384_registers_and_proves() {
    let key = P384::new(0x21);
    let registered = verify(
        &key.app_proof("ES384", true),
        KeyProofShape::App,
        ProofKey::Embedded,
    )
    .expect("an ES384 registration over P-384 verifies");
    assert_eq!(registered.key.to_jwk(), key.jwk());

    let stored = registered.key;
    let proved = verify(
        &key.app_proof("ES384", false),
        KeyProofShape::App,
        ProofKey::Stored(&stored),
    )
    .expect("a later ES384 proof verifies under the stored P-384 key");
    assert_eq!(proved.thumbprint, registered.thumbprint);
}

/// A browser that picks `ES384` from the offer registers a P-384 key and
/// proves it later under the stored one.
#[test]
fn a_browser_shape_proof_signed_es384_registers_and_proves() {
    let key = P384::new(0x22);
    let registered = verify(
        &key.browser_proof("ES384", true),
        KeyProofShape::Browser,
        ProofKey::Embedded,
    )
    .expect("an ES384 registration over P-384 verifies");
    assert_eq!(registered.key.to_jwk(), key.jwk());

    let stored = registered.key;
    let proved = verify(
        &key.browser_proof("ES384", false),
        KeyProofShape::Browser,
        ProofKey::Stored(&stored),
    )
    .expect("a later ES384 proof verifies under the stored P-384 key");
    assert_eq!(proved.thumbprint, registered.thumbprint);
}

/// The draft lets a server offer `RS256` and `none` as well. Neither is
/// offered here, and a browser-shaped proof that names one is refused by
/// its `alg`, whatever key it carries.
#[test]
fn a_browser_shape_proof_with_an_algorithm_never_offered_is_refused() {
    let key = P384::new(0x27);
    for alg in ["RS256", "none", "ES512", "es384", ""] {
        assert_eq!(
            verify(
                &key.browser_proof(alg, true),
                KeyProofShape::Browser,
                ProofKey::Embedded
            )
            .map(|v| v.thumbprint),
            Err(KeyProofError::Algorithm),
            "{alg:?}"
        );
    }
}

/// One key, one algorithm: an `ES256` proof carrying a P-384 key, an
/// `ES384` proof carrying a P-256 key, and a proof of either curve under a
/// stored key of the other are refused.
#[test]
fn a_key_of_one_curve_verifies_no_proof_whose_alg_names_the_other() {
    let p384 = super::testing::SoftwareKey::p384_from_seed([0x23; 48]);
    let p256 = super::testing::SoftwareKey::from_seed([0x24; 32]);
    for shape in [KeyProofShape::App, KeyProofShape::Browser] {
        for (signer, alg) in [(&p384, "ES256"), (&p256, "ES384")] {
            let (mut header, claims) = signer.proof_parts(shape, TARGET, CHALLENGE, true);
            header["alg"] = json!(alg);
            let jws = signer.sign_parts(&header, &claims);
            assert_eq!(
                verify(&jws, shape, ProofKey::Embedded).map(|v| v.thumbprint),
                Err(KeyProofError::Algorithm),
                "{shape:?} {alg}"
            );
        }
        for (signer, stored) in [(&p384, p256.public()), (&p256, p384.public())] {
            let jws = signer.sign(shape, TARGET, CHALLENGE, false);
            assert_eq!(
                verify(&jws, shape, ProofKey::Stored(&stored)).map(|v| v.thumbprint),
                Err(KeyProofError::Algorithm),
                "{shape:?}"
            );
        }
    }
}

/// A proof whose `alg` signs over P-256 is refused by the `crv` of the key
/// it carries, before that key's coordinates are read: here coordinates of
/// no point, and of the wrong length, which a read would refuse as a key
/// fault. A curve the proof's `alg` does not name is no parser its sender
/// reaches.
#[test]
fn a_carried_key_on_another_curve_than_the_alg_is_refused_before_its_coordinates_are_read() {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let signer = P384::new(0x26);
    for coordinate in [b64.encode([0u8; 48]), b64.encode([1u8; 7])] {
        let header = json!({
            "alg": "ES256", "typ": APP_PROOF_TYP,
            "jwk": { "kty": "EC", "crv": "P-384", "x": coordinate, "y": coordinate },
        });
        let claims = json!({ "htm": TARGET.method, "htu": TARGET.url, "nonce": CHALLENGE });
        let jws = signer.sign(&header, &claims);
        assert_eq!(
            verify(&jws, KeyProofShape::App, ProofKey::Embedded).map(|v| v.thumbprint),
            Err(KeyProofError::Algorithm),
            "{coordinate}"
        );
    }
}

/// A request proof in the app shape over P-384 verifies under the stored
/// key and as a carried key compared with it.
#[test]
fn an_es384_request_proof_verifies_under_its_stored_key() {
    let key = super::testing::SoftwareKey::p384_from_seed([0x25; 48]);
    let check = RequestProofCheck {
        target: TARGET,
        now_unix: 1_000,
        max_age: std::time::Duration::from_secs(60),
        max_ahead: std::time::Duration::from_secs(5),
    };
    let jws = key.sign_request(TARGET, 1_000, "jti-1");
    let parsed = parse_key_proof(&jws, KeyProofShape::App).expect("parses");
    let stored = key.public();
    let verified = parsed.verify_request(check, &stored).expect("verifies");
    assert_eq!(verified.key, stored);
    let carried = parsed
        .verify_request_carried(check)
        .and_then(|carried| carried.for_key(&stored))
        .expect("the carried key is the stored one");
    assert_eq!(carried.thumbprint, stored.thumbprint());
}

#[test]
fn each_shape_names_its_algorithms() {
    assert_eq!(KeyProofShape::App.algorithms(), ["ES384", "ES256"]);
    assert_eq!(KeyProofShape::Browser.algorithms(), ["ES384", "ES256"]);
}

/// A test key is a secret all the same: its `Debug` names the type and none
/// of the key.
#[test]
fn a_software_key_does_not_print_its_secret() {
    for key in [
        SoftwareKey::from_seed([7; 32]),
        SoftwareKey::generate_p384(&axess_rng::testing::MockRng::new(7)),
    ] {
        assert_eq!(format!("{key:?}"), "SoftwareKey(***)");
    }
}
