//! The local IdP's keys: ES384 over P-384 beside ES256, generated and
//! imported, as the default of the test fixture; and RSA keys generated at
//! 3072 bits while imported ones are held to 2048.

#![cfg(all(feature = "local-idp", feature = "testing"))]

use std::sync::Arc;

use axess_clock::SignedDuration;
use axess_clock::testing::MockClock;
use axess_core::local_idp::{LocalIdpSigningKey, MintClaims};
use axess_core::testing::local_idp::LocalIdpFixture;
use axess_factors::jwt::verifier::JwtVerifier;
use jsonwebtoken::Algorithm;

/// No claims beyond the registered ones.
#[derive(serde::Deserialize)]
struct NoExtraClaims {}

const ISSUER: &str = "https://idp.example.org";
const AUDIENCE: &str = "example-api";

/// A P-384 key in SEC1 PEM, and the same key in PKCS#8 PEM. Test material,
/// generated for these tests and used nowhere else.
const P384_SEC1_PEM: &str = "-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDBP3WdXYIDBoEz4YHoFApTFuHUN+hD/wPNb9oJorWfnGW/jmH8xUh+2
zmjad7fs1i2gBwYFK4EEACKhZANiAATrGLYeBKLtlehamDQRXD2xRGMhhxRXYiSk
/C35zh5kn6Y6xA3ROsAUg7ITIOCGSd8lqJl/o0NSxGnns4g6uwzz5k5NcmC3c2Vu
XRzuoIeVw8I0LGe0xdIpAR1v+E+rq1M=
-----END EC PRIVATE KEY-----
";
const P384_PKCS8_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDBP3WdXYIDBoEz4YHoF
ApTFuHUN+hD/wPNb9oJorWfnGW/jmH8xUh+2zmjad7fs1i2hZANiAATrGLYeBKLt
lehamDQRXD2xRGMhhxRXYiSk/C35zh5kn6Y6xA3ROsAUg7ITIOCGSd8lqJl/o0NS
xGnns4g6uwzz5k5NcmC3c2VuXRzuoIeVw8I0LGe0xdIpAR1v+E+rq1M=
-----END PRIVATE KEY-----
";
/// A P-256 key in PKCS#8 PEM, offered under ES384 to see it refused.
const P256_PKCS8_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgANNUROXgMonJkNi/
SUT7DvBcdhaBtO1CemXclB7WG+ihRANCAAQ7DOlfbkMDVibRgV2+UzEH7OAWhU3I
ec80og2TvBgmDG8mjgIf2ffoLw9p8D6jCTOjTnCtp/KsTt8SZQFaW1eO
-----END PRIVATE KEY-----
";

fn claims() -> MintClaims {
    let now = MockClock::reference_time();
    let expires_at = now
        .checked_add(SignedDuration::minutes(5))
        .expect("inside the range");
    MintClaims::new("worker-1", expires_at)
        .with_audience(AUDIENCE)
        .with_issued_at(now)
}

/// What `fixture`, built on `clock`, mints says `alg` in its header, its JWK
/// names the curve of that algorithm, and a verifier on the same clock built
/// from its JWKS accepts it.
async fn signs_and_verifies(
    fixture: LocalIdpFixture,
    clock: &MockClock,
    alg: Algorithm,
    crv: &str,
) {
    let token = fixture.mint(&claims());
    let header = jsonwebtoken::decode_header(&token).expect("a header");
    assert_eq!(header.alg, alg);
    let jwk = serde_json::to_value(fixture.signing_key().jwk()).expect("a JWK");
    assert_eq!(jwk["crv"], crv);
    assert_eq!(jwk["alg"], format!("{alg:?}"));
    let verified = JwtVerifier::new(fixture.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_issuer(ISSUER)
        .with_audience(AUDIENCE)
        .verify::<NoExtraClaims>(&token)
        .await
        .expect("the token verifies");
    assert_eq!(verified.sub.as_deref(), Some("worker-1"));
}

#[tokio::test]
async fn the_local_idp_generates_and_imports_es384_keys() {
    let clock = MockClock::at_reference();
    let generated = LocalIdpFixture::try_with_algorithm(ISSUER, Algorithm::ES384)
        .expect("an ES384 key is generated")
        .with_clock(clock.clone());
    signs_and_verifies(generated, &clock, Algorithm::ES384, "P-384").await;

    for pem in [P384_SEC1_PEM, P384_PKCS8_PEM] {
        let key = LocalIdpSigningKey::from_ec_pem(pem, "p384", Algorithm::ES384)
            .expect("a P-384 PEM imports under ES384");
        assert_eq!(key.algorithm(), Algorithm::ES384);
        let fixture = LocalIdpFixture::with_signing_key(ISSUER, key).with_clock(clock.clone());
        signs_and_verifies(fixture, &clock, Algorithm::ES384, "P-384").await;
    }
}

#[test]
fn a_key_of_one_curve_is_refused_under_the_other_curves_algorithm() {
    assert!(LocalIdpSigningKey::from_ec_pem(P256_PKCS8_PEM, "k", Algorithm::ES384).is_err());
    assert!(LocalIdpSigningKey::from_ec_pem(P384_PKCS8_PEM, "k", Algorithm::ES256).is_err());
}

#[tokio::test]
async fn the_default_fixture_signs_es384() {
    let clock = MockClock::at_reference();
    let fixture = LocalIdpFixture::new(ISSUER).with_clock(clock.clone());
    signs_and_verifies(fixture, &clock, Algorithm::ES384, "P-384").await;
}

#[cfg(feature = "local-idp-rsa")]
#[test]
fn generated_rsa_keys_are_3072_bits() {
    use base64::Engine as _;
    for alg in [Algorithm::RS256, Algorithm::RS384, Algorithm::RS512] {
        let key = LocalIdpSigningKey::generate_rsa_with_algorithm(alg);
        let jwk = serde_json::to_value(key.jwk()).expect("a JWK");
        let modulus = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jwk["n"].as_str().expect("an RSA modulus"))
            .expect("base64url");
        assert_eq!(modulus.len() * 8, 3072, "{alg:?}");
    }
}
