//! `jwt_validation_tests`: the unit tests of `validation.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;
use crate::jwt::encode;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{EncodingKey, Header};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;

/// Generate an RSA-2048 key pair and return (private DER, JwkSet with one key, kid).
fn rsa_keypair() -> (Vec<u8>, JwkSet, String) {
    let mut rng = getrandom::SysRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
    let public_key = private_key.to_public_key();
    let kid = "test-key-1".to_string();

    let private_der = private_key
        .to_pkcs1_der()
        .expect("PKCS1 DER encode")
        .as_bytes()
        .to_vec();

    let n = URL_SAFE_NO_PAD.encode(public_key.n_bytes());
    let e = URL_SAFE_NO_PAD.encode(public_key.e_bytes());

    let jwk_json = serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": n,
            "e": e,
        }]
    });
    let jwks: JwkSet = serde_json::from_value(jwk_json).expect("JwkSet parse");

    (private_der, jwks, kid)
}

/// Sign a JWT with the given claims, kid, and algorithm.
fn sign_jwt(claims: &serde_json::Value, kid: &str, private_der: &[u8]) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let key = EncodingKey::from_rsa_der(private_der);
    encode(&header, claims, &key).expect("JWT encode")
}

fn sample_claims() -> serde_json::Value {
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "user-42",
        "aud": "example-api",
        "exp": now + 3600,
        "iat": now,
    })
}

// ── Happy path ─────────────────────────────────────────────────────

/// Valid RS256 JWT against its own JWKS verifies successfully.
#[test]
fn valid_rs256_jwt_verifies() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, Some("example-api"), &JwsPolicy::default());
    assert!(result.is_ok(), "valid JWT must verify: {result:?}");

    let claims = result.unwrap();
    assert_eq!(claims["sub"], "user-42");
}

/// Pin the strict-greater boundary `now > exp + leeway` on line
/// 285. At `now == exp + leeway` (the inclusive expiry boundary)
/// the token must STILL be accepted. Kills `> → >=` which would
/// reject tokens at the boundary and cut every token's usable
/// lifetime short by `1` second.
#[test]
fn verify_jwt_accepts_at_exact_exp_plus_leeway_boundary() {
    use axess_clock::Timestamp;
    use axess_clock::testing::MockClock;
    let (der, jwks, kid) = rsa_keypair();
    // Token expires at t=1_000_000_100; leeway = 60; clock at
    // exp + leeway = 1_000_000_160.
    let exp = 1_000_000_100i64;
    let leeway: u64 = 60;
    let now = exp + leeway as i64;
    let claims = serde_json::json!({ "iss": "x", "sub": "u", "exp": exp });
    let token = sign_jwt(&claims, &kid, &der);
    let clock = MockClock::at(Timestamp::from_unix_seconds(now).unwrap());
    let cfg = ValidationConfig {
        audience: None,
        leeway: std::time::Duration::from_secs(leeway),
        allow_any_audience: true,
        allow_any_issuer: true,
        ..ValidationConfig::default()
    };
    let result = verify_jwt(&token, &jwks, &cfg, &JwsPolicy::default(), &clock);
    assert!(
        result.is_ok(),
        "token at exact exp+leeway boundary must verify (kills `> → >=` on line 285): {result:?}"
    );

    // And one second past must reject; confirms the boundary is at
    // the right value, not shifted.
    let clock_after = MockClock::at(Timestamp::from_unix_seconds(now + 1).unwrap());
    let result_after = verify_jwt(&token, &jwks, &cfg, &JwsPolicy::default(), &clock_after);
    assert!(
        matches!(result_after, Err(JwtError::VerificationFailed(_))),
        "token one second past exp+leeway must reject: {result_after:?}"
    );
}

/// Pin the strict-less boundary `now < nbf - leeway`
/// at `now == nbf - leeway` the token must STILL be accepted
/// (it just became valid). Kills `< → <=` which would reject
/// tokens at the boundary, opening a 1-second blackout right at
/// validity start.
#[test]
fn verify_jwt_accepts_at_exact_nbf_minus_leeway_boundary() {
    use axess_clock::Timestamp;
    use axess_clock::testing::MockClock;
    let (der, jwks, kid) = rsa_keypair();
    // Token nbf = 1_000_000_500; leeway = 60; clock at
    // nbf - leeway = 1_000_000_440 (exactly the boundary).
    let nbf = 1_000_000_500i64;
    let leeway: u64 = 60;
    let now = nbf - leeway as i64;
    // Add a far-future exp so the exp check passes unconditionally.
    let claims = serde_json::json!({
        "iss": "x",
        "sub": "u",
        "nbf": nbf,
        "exp": nbf + 3600,
    });
    let token = sign_jwt(&claims, &kid, &der);
    let clock = MockClock::at(Timestamp::from_unix_seconds(now).unwrap());
    let cfg = ValidationConfig {
        audience: None,
        leeway: std::time::Duration::from_secs(leeway),
        allow_any_audience: true,
        allow_any_issuer: true,
        ..ValidationConfig::default()
    };
    let result = verify_jwt(&token, &jwks, &cfg, &JwsPolicy::default(), &clock);
    assert!(
        result.is_ok(),
        "token at exact nbf-leeway boundary must verify (kills `< → <=` on line 291): {result:?}"
    );

    // And one second before must reject.
    let clock_before = MockClock::at(Timestamp::from_unix_seconds(now - 1).unwrap());
    let result_before = verify_jwt(&token, &jwks, &cfg, &JwsPolicy::default(), &clock_before);
    assert!(
        matches!(result_before, Err(JwtError::VerificationFailed(_))),
        "token one second before nbf-leeway must reject: {result_before:?}"
    );
}

/// Audience validation disabled when `expected_audience` is None.
#[test]
fn audience_none_skips_aud_check() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        result.is_ok(),
        "audience=None must skip aud check: {result:?}"
    );
}

// ── Algorithm policy ───────────────────────────────────────────────

/// A token signed under an algorithm the policy does not hold is refused
/// before any key is looked at, however good its signature.
#[test]
fn an_algorithm_outside_the_policy_is_refused() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), &kid, &der);

    let es256_only = JwsPolicy::new([Algorithm::ES256]).expect("asymmetric");
    let result = verify_jwt_signature(&token, &jwks, None, &es256_only);
    assert!(
        matches!(result, Err(JwtError::DisallowedAlgorithm(Algorithm::RS256))),
        "RS256 outside the policy must be refused: {result:?}"
    );
}

// ── KID handling ───────────────────────────────────────────────────

/// JWT with no `kid` header is rejected. Pins the MissingKid branch.
#[test]
fn missing_kid_rejected() {
    let (der, jwks, _) = rsa_keypair();
    // Sign without kid
    let mut header = Header::new(Algorithm::RS256);
    header.kid = None;
    let key = EncodingKey::from_rsa_der(&der);
    let token = encode(&header, &sample_claims(), &key).expect("encode");

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::MissingKid)),
        "missing kid must be rejected: {result:?}"
    );
}

/// JWT with unknown `kid` is rejected. Pins the UnknownKid branch.
#[test]
fn unknown_kid_rejected() {
    let (der, jwks, _) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), "nonexistent-kid", &der);

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::UnknownKid(ref k)) if k == "nonexistent-kid"),
        "unknown kid must be rejected: {result:?}"
    );
}

/// A token over the size limit is refused before its header is decoded, and
/// one at the limit gets as far as the header.
#[test]
fn oversized_token_is_refused_before_any_decoding() {
    let (_, jwks, _) = rsa_keypair();
    let over = "a".repeat(crate::jwt::claims::MAX_JWT_BYTES + 1);
    let result = verify_jwt_signature(&over, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::TooLarge { len, max })
            if len == over.len() && max == crate::jwt::claims::MAX_JWT_BYTES),
        "{result:?}"
    );
    let at_limit = "a".repeat(crate::jwt::claims::MAX_JWT_BYTES);
    let result = verify_jwt_signature(&at_limit, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::InvalidHeader(_))),
        "{result:?}"
    );
}

/// The `kid` an error carries is cut, whatever the header held.
#[test]
fn unknown_kid_in_the_error_is_truncated() {
    let (der, jwks, _) = rsa_keypair();
    let long_kid = "k".repeat(2000);
    let token = sign_jwt(&sample_claims(), &long_kid, &der);

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    match result {
        Err(JwtError::UnknownKid(k)) => {
            assert!(k.len() <= MAX_KID_ECHO_BYTES, "{} bytes", k.len());
            assert!(k.starts_with("kkkk") && k.ends_with("..."));
        }
        other => panic!("expected UnknownKid, got {other:?}"),
    }
    assert_eq!(echo_kid("short"), "short");
    // A multi-byte character is never split.
    let wide = "é".repeat(100);
    assert!(echo_kid(&wide).is_char_boundary(echo_kid(&wide).len() - 3));
}

/// The `kid` of a token nobody has verified is the sender's text: a line
/// break, an escape sequence or a Unicode line separator in it reaches the
/// error escaped, so it cannot forge a log line.
#[test]
fn unknown_kid_in_the_error_is_escaped() {
    let (der, jwks, _) = rsa_keypair();
    let token = sign_jwt(
        &sample_claims(),
        "k1\nWARN forged line\r\u{1b}[31m\u{2028}",
        &der,
    );

    let err = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default())
        .expect_err("the kid names no key");
    assert!(matches!(err, JwtError::UnknownKid(_)), "{err:?}");
    let text = err.to_string();
    assert!(
        !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "{text:?}"
    );
    assert!(text.contains("k1\\nWARN forged line\\r"), "{text}");
}

// ── Algorithm mismatch ─────────────────────────────────────────────

/// JWK declares `alg: RS256` but JWT header says RS384 → rejected.
/// Prevents key confusion attacks across a rotating JWKS with mixed key types.
#[test]
fn algorithm_mismatch_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    // Sign with RS384 but JWK declares RS256
    let mut header = Header::new(Algorithm::RS384);
    header.kid = Some(kid);
    let key = EncodingKey::from_rsa_der(&der);
    let token = encode(&header, &sample_claims(), &key).expect("encode");

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::AlgorithmMismatch { .. })),
        "alg mismatch must be rejected: {result:?}"
    );
}

// ── Audience mismatch ──────────────────────────────────────────────

/// Wrong audience is rejected by jsonwebtoken's aud validation.
#[test]
fn wrong_audience_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, Some("wrong-client"), &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::VerificationFailed(_))),
        "wrong audience must be rejected: {result:?}"
    );
}

// ── Malformed input ────────────────────────────────────────────────

/// Completely garbage input is rejected at the header decode stage.
#[test]
fn garbage_input_rejected() {
    let jwks = JwkSet { keys: vec![] };
    let result = verify_jwt_signature("not-a-jwt", &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::InvalidHeader(_))),
        "garbage input must fail at header decode: {result:?}"
    );
}

/// Expired JWT is rejected (jsonwebtoken validates `exp` by default).
#[test]
fn expired_jwt_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    let mut claims = sample_claims();
    claims["exp"] = serde_json::json!(0); // epoch = long expired
    let token = sign_jwt(&claims, &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::VerificationFailed(_))),
        "expired JWT must be rejected: {result:?}"
    );
}

// ── Claims that must be present, and readable ─────────────────────

/// A correctly signed token with no `exp` never expires; the verifier
/// refuses it by default rather than accepting it forever.
#[test]
fn missing_exp_rejected_by_default() {
    let (der, jwks, kid) = rsa_keypair();
    let mut claims = sample_claims();
    claims.as_object_mut().unwrap().remove("exp");
    let token = sign_jwt(&claims, &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::VerificationFailed(ref m)) if m.contains("exp")),
        "a token without exp must be rejected: {result:?}"
    );

    // Only a caller that turns the requirement off takes it.
    let mut config = lax_config();
    config.require_exp = false;
    assert!(
        verify_jwt(
            &token,
            &jwks,
            &config,
            &JwsPolicy::default(),
            &axess_clock::testing::MockClock::at_reference()
        )
        .is_ok()
    );
}

/// An `exp` the verifier cannot read as an integer (a float, a string) is
/// not "no exp" and not "a far future": it is refused for what it is, also
/// by a caller that takes a token with no `exp`.
#[test]
fn non_integer_exp_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    let clock = axess_clock::testing::MockClock::at_reference();
    let verify = |claims: &serde_json::Value, require_exp: bool| {
        let config = ValidationConfig {
            require_exp,
            ..lax_config()
        };
        let token = sign_jwt(claims, &kid, &der);
        verify_jwt(&token, &jwks, &config, &JwsPolicy::default(), &clock)
    };
    for exp in [
        serde_json::json!(1.0e9),
        serde_json::json!("1"),
        serde_json::json!(true),
    ] {
        let mut claims = sample_claims();
        claims["exp"] = exp.clone();
        for require_exp in [true, false] {
            let result = verify(&claims, require_exp);
            assert!(
                matches!(
                    result,
                    Err(JwtError::VerificationFailed(ref m)) if m == "exp claim is not an integer"
                ),
                "exp {exp} with require_exp {require_exp} must be rejected: {result:?}"
            );
        }
    }
    // The same token with an integer `exp` verifies either way.
    for require_exp in [true, false] {
        let result = verify(&sample_claims(), require_exp);
        assert!(result.is_ok(), "{result:?}");
    }
}

/// An `nbf` that is present but not an integer is refused the same way,
/// rather than skipping the not-before check.
#[test]
fn non_integer_nbf_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    let mut claims = sample_claims();
    claims["nbf"] = serde_json::json!("0");
    let token = sign_jwt(&claims, &kid, &der);
    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::VerificationFailed(ref m)) if m.contains("nbf")),
        "a non-integer nbf must be rejected: {result:?}"
    );
}

/// A pinned issuer is enforced on a token that carries NO `iss`: a token
/// minted by the same key for another service must not pass the pin by
/// leaving the claim out.
#[test]
fn missing_iss_rejected_when_issuer_pinned() {
    let (der, jwks, kid) = rsa_keypair();
    let mut claims = sample_claims();
    claims.as_object_mut().unwrap().remove("iss");
    let token = sign_jwt(&claims, &kid, &der);

    let mut config = lax_config();
    config.issuer = Some("https://idp.example.com".to_string());
    let result = verify_jwt(
        &token,
        &jwks,
        &config,
        &JwsPolicy::default(),
        &axess_clock::testing::MockClock::at_reference(),
    );
    assert!(
        result.is_err(),
        "a pinned issuer must require the claim: {result:?}"
    );

    // With the claim present and matching, the same config accepts it.
    let token = sign_jwt(&sample_claims(), &kid, &der);
    assert!(
        verify_jwt(
            &token,
            &jwks,
            &config,
            &JwsPolicy::default(),
            &axess_clock::testing::MockClock::at_reference()
        )
        .is_ok()
    );
}

/// The same for a pinned audience.
#[test]
fn missing_aud_rejected_when_audience_pinned() {
    let (der, jwks, kid) = rsa_keypair();
    let mut claims = sample_claims();
    claims.as_object_mut().unwrap().remove("aud");
    let token = sign_jwt(&claims, &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, Some("example-api"), &JwsPolicy::default());
    assert!(
        result.is_err(),
        "a pinned audience must require the claim: {result:?}"
    );
}

// ── Signature tampering ────────────────────────────────────────────

/// Tampered signature is rejected. Flips a byte in the signature
/// segment to simulate an attacker modifying claims after signing.
#[test]
fn tampered_signature_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), &kid, &der);

    // Flip a byte in the signature (last segment)
    let parts: Vec<&str> = token.split('.').collect();
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("b64 decode sig");
    sig_bytes[0] ^= 0xFF;
    let tampered_sig = URL_SAFE_NO_PAD.encode(&sig_bytes);
    let tampered = format!("{}.{}.{}", parts[0], parts[1], tampered_sig);

    let result = verify_jwt_signature(&tampered, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::VerificationFailed(_))),
        "tampered signature must be rejected: {result:?}"
    );
}

// ── Symmetric algorithms and key use ───────────────────────────────

/// A symmetric algorithm cannot be put in a policy, and an HMAC token does
/// not verify under any policy: an HMAC key published in a JWKS lets anyone
/// who can read the set forge tokens.
#[test]
fn an_hmac_token_is_refused_and_no_policy_can_list_its_algorithm() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let secret = b"a-shared-secret-published-in-the-jwks";
    let jwks: JwkSet = serde_json::from_value(serde_json::json!({
        "keys": [{
            "kty": "oct",
            "kid": "hmac-1",
            "k": URL_SAFE_NO_PAD.encode(secret),
        }]
    }))
    .expect("JwkSet parse");
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("hmac-1".to_string());
    let key = EncodingKey::from_secret(secret).expect("a non-empty HMAC key");
    let token = encode(&header, &sample_claims(), &key).expect("encode");

    assert_eq!(
        JwsPolicy::new([Algorithm::HS256, Algorithm::RS256, Algorithm::ES256]),
        Err(JwsPolicyError::NotAsymmetric(Algorithm::HS256))
    );
    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::DisallowedAlgorithm(Algorithm::HS256))),
        "an HS256 token must not verify: {result:?}"
    );
}

/// A key published for encryption is not a signature key.
#[test]
fn a_jwk_marked_for_encryption_is_not_a_signature_key() {
    let (der, jwks, kid) = rsa_keypair();
    let mut value = serde_json::to_value(&jwks).expect("serialise");
    value["keys"][0]["use"] = serde_json::json!("enc");
    let jwks: JwkSet = serde_json::from_value(value).expect("JwkSet parse");
    let token = sign_jwt(&sample_claims(), &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(&result, Err(JwtError::KeyConstruction(m)) if m.contains("use")),
        "a `use: enc` key must not verify signatures: {result:?}"
    );

    // And `use: sig`, or no `use` at all, still verifies.
    let (der, jwks, kid) = rsa_keypair();
    let mut value = serde_json::to_value(&jwks).expect("serialise");
    value["keys"][0].as_object_mut().unwrap().remove("use");
    let jwks: JwkSet = serde_json::from_value(value).expect("JwkSet parse");
    let token_no_use = sign_jwt(&sample_claims(), &kid, &der);
    assert!(verify_jwt_signature(&token_no_use, &jwks, None, &JwsPolicy::default()).is_ok());
    let _ = token;
}

/// `key_ops` says what a key may be used for as `use` does (RFC 7517
/// section 4.3): a key that lists its operations without `verify` is not a
/// signature key.
#[test]
fn a_jwk_whose_operations_leave_out_verify_is_not_a_signature_key() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), &kid, &der);
    let verdict = |key_ops: serde_json::Value| {
        let mut value = serde_json::to_value(&jwks).expect("serialise");
        let key = value["keys"][0].as_object_mut().unwrap();
        key.remove("use");
        key.insert("key_ops".to_owned(), key_ops);
        let jwks: JwkSet = serde_json::from_value(value).expect("JwkSet parse");
        verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default())
    };

    let refused = verdict(serde_json::json!(["encrypt", "wrapKey"]));
    assert!(
        matches!(&refused, Err(JwtError::KeyConstruction(m)) if m.contains("key_ops")),
        "{refused:?}"
    );
    assert!(verdict(serde_json::json!(["verify"])).is_ok());
}

/// A named key verifies a token exactly when its `use` and `key_ops` say
/// that it may, by the table every such path is held to.
#[test]
fn a_named_key_verifies_only_what_it_is_published_for() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&sample_claims(), &kid, &der);
    let key = serde_json::to_value(&jwks.keys[0]).expect("serialise");
    let mut wrong = Vec::new();
    for case in axess_testing::jwk_uses::jwk_uses() {
        let set = serde_json::json!({ "keys": [case.on(key.clone())] });
        let verified = serde_json::from_value(set).is_ok_and(|set| {
            verify_jwt_signature(&token, &set, None, &JwsPolicy::default()).is_ok()
        });
        if verified != case.verifies {
            wrong.push(case);
        }
    }
    assert!(wrong.is_empty(), "RFC 7517 says otherwise: {wrong:#?}");
}

/// A token whose header lists, under `crit`, an extension parameter the
/// verifier does not understand is refused, though the key it names signed
/// it (RFC 7515 section 4.1.11): the signer asked every recipient that cannot
/// process the parameter to reject the token. The same token without `crit`
/// verifies, so the refusal is the header's.
#[test]
fn a_token_with_an_unknown_critical_header_parameter_is_refused() {
    let (der, jwks, kid) = rsa_keypair();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    header.extras.insert("urn:example:policy", "acme");
    let key = EncodingKey::from_rsa_der(&der);
    let plain = encode(&header, &sample_claims(), &key).expect("encode");
    assert!(
        verify_jwt_signature(&plain, &jwks, Some("example-api"), &JwsPolicy::default()).is_ok(),
        "the extension parameter alone is ignored"
    );

    header.crit = Some(vec!["urn:example:policy".to_string()]);
    let critical = encode(&header, &sample_claims(), &key).expect("encode");
    let result = verify_jwt_signature(&critical, &jwks, Some("example-api"), &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::VerificationFailed(_))),
        "a critical parameter the verifier does not understand must refuse the token: {result:?}"
    );
}

/// An HMAC key with no bytes, in the key set under the token's `kid`, is
/// refused when its key is built: it is no key, and nothing it would verify
/// was signed by anyone in particular.
#[test]
fn an_empty_hmac_key_in_the_key_set_is_refused_when_its_key_is_built() {
    let (der, _, kid) = rsa_keypair();
    let jwks: JwkSet = serde_json::from_value(serde_json::json!({
        "keys": [{ "kty": "oct", "kid": kid, "k": "" }]
    }))
    .expect("JwkSet parse");
    let token = sign_jwt(&sample_claims(), &kid, &der);

    let result = verify_jwt_signature(&token, &jwks, None, &JwsPolicy::default());
    assert!(
        matches!(result, Err(JwtError::KeyConstruction(_))),
        "an empty HMAC key must be refused as a key: {result:?}"
    );
}

/// A config that pins nothing and says so, for the tests of the other checks.
fn lax_config() -> ValidationConfig {
    ValidationConfig {
        allow_any_audience: true,
        allow_any_issuer: true,
        ..ValidationConfig::new()
    }
}

/// `verify_jwt` with a config that pins no audience or no issuer refuses
/// unless the config says that is intended; a pin or the flag lifts it.
#[test]
fn verify_jwt_refuses_an_unpinned_audience_and_issuer_unless_waived() {
    let (der, jwks, kid) = rsa_keypair();
    let mut claims = sample_claims();
    claims["iss"] = serde_json::json!("https://idp.example.com");
    claims["aud"] = serde_json::json!("svc");
    let token = sign_jwt(&claims, &kid, &der);
    let verify = |config: &ValidationConfig| {
        verify_jwt(
            &token,
            &jwks,
            config,
            &JwsPolicy::default(),
            &axess_clock::testing::MockClock::at_reference(),
        )
    };

    let none = ValidationConfig::new();
    let err = verify(&none).expect_err("nothing pinned");
    assert!(err.to_string().contains("audience"), "{err}");

    let mut audience_only = ValidationConfig::new();
    audience_only.audience = Some("svc".to_string());
    let err = verify(&audience_only).expect_err("no issuer pinned");
    assert!(err.to_string().contains("issuer"), "{err}");

    let mut issuer_only = ValidationConfig::new();
    issuer_only.issuer = Some("https://idp.example.com".to_string());
    let err = verify(&issuer_only).expect_err("no audience pinned");
    assert!(err.to_string().contains("audience"), "{err}");

    let mut pinned = audience_only.clone();
    pinned.issuer = Some("https://idp.example.com".to_string());
    assert!(verify(&pinned).is_ok());

    let mut waived = ValidationConfig::new();
    waived.allow_any_audience = true;
    waived.allow_any_issuer = true;
    assert!(verify(&waived).is_ok());
}

/// The leeway is bounded: a configuration whose `leeway` is above
/// `MAX_LEEWAY` is refused before any token is read, since a large enough
/// leeway keeps an expired token valid for as long as it says. So is one
/// with a fraction of a second, which the whole-second `exp` and `nbf`
/// cannot be compared with and jsonwebtoken would drop.
#[test]
fn a_leeway_past_the_bound_is_refused_by_name() {
    use axess_clock::Timestamp;
    use axess_clock::testing::MockClock;
    use std::time::Duration;
    let (der, jwks, kid) = rsa_keypair();
    let now = 1_000_000_000i64;
    let claims = serde_json::json!({ "iss": "x", "sub": "u", "exp": now + 60 });
    let token = sign_jwt(&claims, &kid, &der);
    let clock = MockClock::at(Timestamp::from_unix_seconds(now).unwrap());
    let with_leeway = |leeway: Duration| ValidationConfig {
        audience: None,
        leeway,
        allow_any_audience: true,
        allow_any_issuer: true,
        ..ValidationConfig::default()
    };
    let at_bound = verify_jwt(
        &token,
        &jwks,
        &with_leeway(MAX_LEEWAY),
        &JwsPolicy::default(),
        &clock,
    );
    assert!(at_bound.is_ok(), "the bound itself verifies: {at_bound:?}");
    for (leeway, says) in [
        (MAX_LEEWAY + Duration::from_secs(1), "above the bound"),
        (
            Duration::from_millis(60_500),
            "not a whole number of seconds",
        ),
        (
            MAX_LEEWAY - Duration::from_nanos(1),
            "not a whole number of seconds",
        ),
    ] {
        match verify_jwt(
            &token,
            &jwks,
            &with_leeway(leeway),
            &JwsPolicy::default(),
            &clock,
        ) {
            Err(JwtError::VerificationFailed(why)) => {
                assert!(
                    why.contains("leeway") && why.contains(says),
                    "the refusal of {leeway:?} names the leeway and says {says:?}: {why}"
                );
            }
            other => panic!("a leeway of {leeway:?} must be refused, got {other:?}"),
        }
    }
}

/// `validate` judges a configuration as the first token would, with no
/// token: a pinned config with a bounded leeway passes, an unbounded leeway
/// and one with a fraction are refused naming the leeway, and an unpinned
/// audience is refused naming it.
#[test]
fn validate_names_an_unbounded_leeway() {
    let mut config = ValidationConfig::new();
    config.issuer = Some("https://idp.example.com".to_string());
    config.audience = Some("example-api".to_string());
    assert!(config.validate().is_ok());
    for (leeway, says) in [
        (MAX_LEEWAY + Duration::from_secs(1), "above the bound"),
        (
            Duration::from_millis(1_500),
            "not a whole number of seconds",
        ),
    ] {
        let refused = ValidationConfig {
            leeway,
            ..config.clone()
        }
        .validate();
        assert!(
            matches!(&refused, Err(JwtError::VerificationFailed(why)) if why.contains("leeway") && why.contains(says)),
            "{leeway:?}: {refused:?}"
        );
    }
    let unpinned = ValidationConfig {
        audience: None,
        ..config
    }
    .validate();
    assert!(
        matches!(&unpinned, Err(JwtError::VerificationFailed(why)) if why.contains("audience")),
        "{unpinned:?}"
    );
}
