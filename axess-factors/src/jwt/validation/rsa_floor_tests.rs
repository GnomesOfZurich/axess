//! `rsa_floor_tests`: the RSA floor of [`JwsPolicy`] on the paths of
//! `validation.rs`, on whichever crypto backend the build compiled in.

use super::*;
use crate::jwt::encode;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{EncodingKey, Header};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;

const KID: &str = "floor-key";

/// An RSA key of `bits`, and a key set publishing it under `kid` for `alg`.
fn rsa_key(bits: usize, alg: &str) -> (RsaPrivateKey, JwkSet) {
    let key = RsaPrivateKey::new(&mut getrandom::SysRng, bits).expect("key generation");
    let public = key.to_public_key();
    let jwks = serde_json::from_value(serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": alg,
            "kid": KID,
            "n": URL_SAFE_NO_PAD.encode(public.n_bytes()),
            "e": URL_SAFE_NO_PAD.encode(public.e_bytes()),
        }]
    }))
    .expect("JwkSet parse");
    (key, jwks)
}

fn claims() -> serde_json::Value {
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "user-42",
        "aud": "example-api",
        "exp": now + 3600,
        "iat": now,
    })
}

/// The signing input of a token with `header` and the sample claims.
fn signing_input(header: &serde_json::Value) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims().to_string())
    )
}

/// A `PS256` token signed by `key` with the `rsa` crate itself, since the
/// aws-lc backend will not sign with a key under 2048 bits.
fn ps256_token(key: &RsaPrivateKey) -> String {
    let input = signing_input(&serde_json::json!({"alg": "PS256", "kid": KID, "typ": "JWT"}));
    let signature = key
        .pss_sign::<rsa::sha2::Sha256>(input.as_bytes())
        .expect("PSS signature");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// An `RS384` token signed through `jsonwebtoken` by `key`.
fn rs384_token(key: &RsaPrivateKey) -> String {
    let der = key.to_pkcs1_der().expect("PKCS1 DER encode");
    let mut header = Header::new(Algorithm::RS384);
    header.kid = Some(KID.to_string());
    encode(
        &header,
        &claims(),
        &EncodingKey::from_rsa_der(der.as_bytes()),
    )
    .expect("JWT encode")
}

fn verify(token: &str, jwks: &JwkSet, policy: &JwsPolicy) -> Result<serde_json::Value, JwtError> {
    verify_jwt_signature(token, jwks, Some("example-api"), policy)
}

/// A 1024-bit RSA key is refused by name, on either backend, before any
/// signature is checked: the token's own signature holds, and a token with
/// a signature that does not hold is refused the same way.
#[test]
fn a_1024_bit_rsa_jwk_is_refused_before_its_signature_is_checked() {
    let (key, jwks) = rsa_key(1024, "PS256");
    let token = ps256_token(&key);
    let (unsigned, _) = token.rsplit_once('.').expect("three parts");
    let forged = format!("{unsigned}.{}", URL_SAFE_NO_PAD.encode([7u8; 128]));
    for token in [&token, &forged] {
        let result = verify(token, &jwks, &JwsPolicy::default());
        assert!(
            matches!(
                result,
                Err(JwtError::WeakRsaKey {
                    bits: 1024,
                    min_bits: 2048
                })
            ),
            "{result:?}"
        );
    }
}

/// The CNSA transition policy refuses an `ES256` token by its algorithm,
/// before any key is looked at, and an `RS384` token whose key has 2048
/// bits by its key; the same `RS384` token verifies under the default
/// policy, so the floor alone refuses it.
#[test]
fn cnsa_transition_refuses_es256_and_a_2048_bit_rs384_key() {
    let cnsa = JwsPolicy::cnsa_transition();
    let (key, jwks) = rsa_key(2048, "RS384");
    let token = rs384_token(&key);

    let result = verify(&token, &jwks, &cnsa);
    assert!(
        matches!(
            result,
            Err(JwtError::WeakRsaKey {
                bits: 2048,
                min_bits: 3072
            })
        ),
        "{result:?}"
    );
    verify(&token, &jwks, &JwsPolicy::default()).expect("2048 bits meet the default floor");

    let es256 = format!(
        "{}.{}",
        signing_input(&serde_json::json!({"alg": "ES256", "kid": KID})),
        URL_SAFE_NO_PAD.encode([0u8; 64])
    );
    let result = verify(&es256, &jwks, &cnsa);
    assert!(
        matches!(result, Err(JwtError::DisallowedAlgorithm(Algorithm::ES256))),
        "{result:?}"
    );
}
