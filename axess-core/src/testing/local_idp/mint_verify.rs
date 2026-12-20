use axess_clock::testing::Shift;
use std::sync::Arc;

use super::*;
use crate::testing::MockClock;
use axess_factors::jwt::policy::JwsPolicy;
use axess_factors::jwt::verifier::JwtVerifier;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct CustomClaims {
    #[serde(default)]
    department: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
}

fn one_hour_from_now() -> Timestamp {
    axess_clock::testing::MockClock::reference_time().plus(SignedDuration::hours(1))
}

#[tokio::test]
async fn mint_roundtrips_through_jwt_verifier() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    // Pin the `issuer()` accessor against `-> ""` / `-> "xyzzy"`.
    assert_eq!(
        idp.issuer(),
        "https://test.idp.local",
        "issuer() must borrow the configured issuer string"
    );
    let claims = MintClaims::new("alice", one_hour_from_now())
        .with_audience("https://api.example.com")
        .with_issued_at(axess_clock::testing::MockClock::reference_time());

    let token = idp.mint(&claims);
    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_issuer("https://test.idp.local")
        .with_audience("https://api.example.com");
    let verified = verifier
        .verify::<CustomClaims>(&token)
        .await
        .expect("happy-path verify");
    assert_eq!(verified.iss.as_deref(), Some("https://test.idp.local"));
    assert_eq!(verified.sub.as_deref(), Some("alice"));
}

#[tokio::test]
async fn mint_propagates_custom_claims() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let claims = MintClaims::new("bob", one_hour_from_now())
        .with_audience("https://api.example.com")
        .with_issued_at(axess_clock::testing::MockClock::reference_time())
        .with_custom_claim("department", serde_json::json!("research"))
        .with_custom_claim("roles", serde_json::json!(["admin", "auditor"]));

    let token = idp.mint(&claims);
    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_audience("https://api.example.com")
        .allow_any_issuer();
    let verified = verifier
        .verify::<CustomClaims>(&token)
        .await
        .expect("verify with custom claims");
    assert_eq!(verified.custom.department.as_deref(), Some("research"));
    assert_eq!(verified.custom.roles, vec!["admin", "auditor"]);
}

#[tokio::test]
async fn audience_mismatch_rejected_by_verifier() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let claims = MintClaims::new("alice", one_hour_from_now())
        .with_audience("https://other.example.com")
        .with_issued_at(axess_clock::testing::MockClock::reference_time());
    let token = idp.mint(&claims);

    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_audience("https://api.example.com")
        .allow_any_issuer();
    let result = verifier.verify::<CustomClaims>(&token).await;
    assert!(
        result.is_err(),
        "audience mismatch must be rejected by the verifier"
    );
}

#[tokio::test]
async fn expired_token_rejected_against_advanced_clock() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let now = clock.now();
    let claims = MintClaims::new("alice", now.plus(SignedDuration::seconds(60)))
        .with_audience("https://api.example.com")
        .with_issued_at(now);
    let token = idp.mint(&claims);

    // Advance the clock past the token's exp + jsonwebtoken default leeway (60s).
    clock.advance(SignedDuration::seconds(200));
    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_audience("https://api.example.com")
        .allow_any_issuer()
        .with_clock(Arc::new(clock));
    let result = verifier.verify::<CustomClaims>(&token).await;
    assert!(
        result.is_err(),
        "expired token must be rejected when clock advances past exp"
    );
}

#[tokio::test]
async fn not_yet_valid_token_rejected_against_pre_nbf_clock() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let now = clock.now();
    let nbf = now.plus(SignedDuration::seconds(600));
    let claims = MintClaims::new("alice", now.plus(SignedDuration::hours(1)))
        .with_audience("https://api.example.com")
        .with_not_before(nbf)
        .with_issued_at(now);
    let token = idp.mint(&claims);

    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_audience("https://api.example.com")
        .allow_any_issuer()
        .with_clock(Arc::new(clock));
    let result = verifier.verify::<CustomClaims>(&token).await;
    assert!(result.is_err(), "pre-nbf clock must reject token");
}

#[tokio::test]
async fn mint_jwt_svid_produces_spiffe_subject() {
    let idp = LocalIdpFixture::new("https://test.idp.local");
    let token = idp.mint_jwt_svid(
        "test.example.org",
        "compute-worker",
        "acme",
        "https://api.example.org",
        SignedDuration::minutes(5),
    );
    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_audience("https://api.example.org")
        .allow_any_issuer();
    let verified = verifier
        .verify::<CustomClaims>(&token)
        .await
        .expect("SVID verify");
    assert_eq!(
        verified.sub.as_deref(),
        Some("spiffe://test.example.org/compute-worker/acme")
    );
}

#[test]
fn jwks_json_serializes_to_well_formed_jwks() {
    let idp = LocalIdpFixture::new("https://test.idp.local");
    let json = idp.jwks_json();
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("JSON parse");
    let keys = parsed
        .get("keys")
        .and_then(|k| k.as_array())
        .expect("keys[]");
    assert_eq!(keys.len(), 1);
    let key = &keys[0];
    assert_eq!(key["kty"], "EC");
    assert_eq!(key["alg"], "ES384");
    assert_eq!(key["use"], "sig");
    assert_eq!(key["crv"], "P-384");
    assert!(key.get("x").is_some());
    assert!(key.get("y").is_some());
    assert!(key.get("d").is_none(), "private scalar must not leak");
}

#[test]
fn with_key_id_overrides_both_jwk_and_signing_header() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local")
        .with_clock(clock.clone())
        .with_key_id("custom-kid");
    assert_eq!(idp.key_id(), "custom-kid");
    let token = idp.mint(&MintClaims::new("alice", one_hour_from_now()));
    let header = jsonwebtoken::decode_header(&token).expect("decode header");
    assert_eq!(header.kid.as_deref(), Some("custom-kid"));

    let json = idp.jwks_json();
    assert!(json.contains("\"kid\":\"custom-kid\""));
}

#[tokio::test]
async fn iss_claim_cannot_be_overridden_via_custom_claims() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let claims = MintClaims::new("alice", one_hour_from_now())
        .with_audience("https://api.example.com")
        .with_issued_at(axess_clock::testing::MockClock::reference_time())
        .with_custom_claim("iss", serde_json::json!("https://evil.idp"));
    let token = idp.mint(&claims);

    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_issuer("https://test.idp.local")
        .with_audience("https://api.example.com");
    let verified = verifier
        .verify::<CustomClaims>(&token)
        .await
        .expect("verify");
    assert_eq!(
        verified.iss.as_deref(),
        Some("https://test.idp.local"),
        "fixture iss must not be overridable via custom claims"
    );
}

#[tokio::test]
async fn multi_audience_validates_against_either() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let claims = MintClaims::new("alice", one_hour_from_now())
        .with_audiences(["https://api.example.com", "https://other.example.com"])
        .with_issued_at(axess_clock::testing::MockClock::reference_time());
    let token = idp.mint(&claims);

    let v1 = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_audience("https://api.example.com")
        .allow_any_issuer();
    let v2 = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_audience("https://other.example.com")
        .allow_any_issuer();
    assert!(v1.verify::<CustomClaims>(&token).await.is_ok());
    assert!(v2.verify::<CustomClaims>(&token).await.is_ok());
}

#[test]
fn clone_shares_keypair() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let clone = idp.clone();
    let token1 = idp.mint(&MintClaims::new("alice", one_hour_from_now()));
    let token2 = clone.mint(&MintClaims::new("alice", one_hour_from_now()));

    let header1 = jsonwebtoken::decode_header(&token1).unwrap();
    let header2 = jsonwebtoken::decode_header(&token2).unwrap();
    assert_eq!(header1.kid, header2.kid);
    assert_eq!(idp.key_id(), clone.key_id());
}

#[cfg(feature = "local-idp-rsa")]
#[test]
fn algorithm_accessor_returns_configured_alg() {
    let idp = LocalIdpFixture::new("https://test.idp.local");
    assert_eq!(idp.algorithm(), Algorithm::ES384);

    let idp384 = LocalIdpFixture::with_algorithm("https://test.idp.local", Algorithm::RS384);
    assert_eq!(idp384.algorithm(), Algorithm::RS384);
}

#[test]
#[should_panic(expected = "LocalIdpFixture::with_algorithm supports")]
fn unsupported_algorithm_panics() {
    let _ = LocalIdpFixture::with_algorithm("https://test", Algorithm::HS256);
}

#[tokio::test]
async fn jti_claim_propagates_to_verified_claims() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let claims = MintClaims::new("alice", one_hour_from_now())
        .with_audience("https://api.example.com")
        .with_issued_at(axess_clock::testing::MockClock::reference_time())
        .with_jwt_id("test-jti-1234");
    let token = idp.mint(&claims);

    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_audience("https://api.example.com")
        .allow_any_issuer();
    let verified = verifier
        .verify::<CustomClaims>(&token)
        .await
        .expect("verify with jti");
    assert_eq!(verified.jti.as_deref(), Some("test-jti-1234"));
}

// ── verifier_algorithms() accessor ──────────────────────────────────

#[test]
fn verifier_algorithms_default_es384_only() {
    let idp = LocalIdpFixture::new("https://idp");
    assert_eq!(idp.verifier_algorithms(), vec![Algorithm::ES384]);
}

#[cfg(feature = "local-idp-rsa")]
#[test]
fn verifier_algorithms_rsa_fixture_rs256_only() {
    let idp = LocalIdpFixture::new_rsa("https://idp");
    assert_eq!(idp.verifier_algorithms(), vec![Algorithm::RS256]);
}

#[test]
fn verifier_algorithms_es256_only() {
    let idp =
        LocalIdpFixture::with_signing_key("https://idp", LocalIdpSigningKey::generate_es256());
    assert_eq!(idp.verifier_algorithms(), vec![Algorithm::ES256]);
}

#[cfg(feature = "local-idp-rsa")]
#[test]
fn verifier_algorithms_rotation_carries_historical_alg() {
    let rsa = LocalIdpSigningKey::generate_rsa().with_key_id("rsa-1");
    let ec = LocalIdpSigningKey::generate_es256().with_key_id("ec-1");
    let idp = LocalIdpFixture::with_signing_key("https://idp", rsa).rotate_signing_key(ec);
    let algs = idp.verifier_algorithms();
    assert!(algs.contains(&Algorithm::ES256), "current alg in set");
    assert!(algs.contains(&Algorithm::RS256), "historical alg in set");
    assert_eq!(algs.len(), 2, "no duplicates");
}

#[cfg(feature = "local-idp-rsa")]
#[test]
fn verifier_algorithms_extra_public_jwk_with_alg_included() {
    let foreign = LocalIdpSigningKey::generate_es256().with_key_id("foreign-ec");
    let idp = LocalIdpFixture::new_rsa("https://idp").with_extra_public_jwk(foreign.jwk().clone());
    let algs = idp.verifier_algorithms();
    assert!(algs.contains(&Algorithm::RS256));
    assert!(algs.contains(&Algorithm::ES256));
}

#[test]
fn verifier_algorithms_extra_public_jwk_without_alg_skipped() {
    let foreign = LocalIdpSigningKey::generate_es256().with_key_id("foreign-ec");
    let mut jwk_no_alg = foreign.jwk().clone();
    jwk_no_alg.common.key_algorithm = None;
    let idp = LocalIdpFixture::new("https://idp").with_extra_public_jwk(jwk_no_alg);
    let algs = idp.verifier_algorithms();
    assert_eq!(algs, vec![Algorithm::ES384], "alg-less extra JWK skipped");
}

#[cfg(feature = "local-idp-rsa")]
#[test]
fn verifier_algorithms_dedupes_when_historical_matches_current() {
    let k1 = LocalIdpSigningKey::generate_rsa().with_key_id("k1");
    let k2 = LocalIdpSigningKey::generate_rsa().with_key_id("k2");
    let idp = LocalIdpFixture::with_signing_key("https://idp", k1).rotate_signing_key(k2);
    let algs = idp.verifier_algorithms();
    assert_eq!(
        algs,
        vec![Algorithm::RS256],
        "same alg dedupes to single entry"
    );
}

#[tokio::test]
async fn verifier_algorithms_make_the_policy_that_verifies_es256() {
    let clock = MockClock::at_reference();
    let idp =
        LocalIdpFixture::with_signing_key("https://idp", LocalIdpSigningKey::generate_es256())
            .with_clock(clock.clone());
    let now = axess_clock::testing::MockClock::reference_time();
    let token = idp.mint(
        &MintClaims::new("alice", now.plus(SignedDuration::hours(1)))
            .with_audience("https://api")
            .with_issued_at(now),
    );
    // Wire the accessor straight into the verifier; no need for the
    // adopter to know which algorithms the fixture happens to use.
    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_clock(Arc::new(clock.clone()))
        .with_audience("https://api")
        .allow_any_issuer()
        .with_policy(JwsPolicy::new(idp.verifier_algorithms()).expect("asymmetric"));
    verifier
        .verify::<CustomClaims>(&token)
        .await
        .expect("ES256 mint verifies under accessor-driven allowlist");
}

/// The fixture models the production IdP: it signs with its own key, so a
/// caller's key-location headers never reach the token.
#[test]
fn mint_with_header_drops_key_location_headers() {
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new("https://test.idp.local").with_clock(clock.clone());
    let mut header = Header {
        jku: Some("https://evil.example/jwks".to_string()),
        x5u: Some("https://evil.example/cert".to_string()),
        x5c: Some(vec!["AAAA".to_string()]),
        jwk: serde_json::from_value(serde_json::json!({"kty": "oct", "k": "AAAA"})).ok(),
        typ: Some("custom-typ".to_string()),
        ..Header::default()
    };
    let token = idp.mint_with_header(
        &MintClaims::new("alice", one_hour_from_now()).with_audience("https://api"),
        &mut header,
    );
    let decoded = jsonwebtoken::decode_header(&token).expect("decode header");
    assert_eq!(decoded.jku, None);
    assert_eq!(decoded.x5u, None);
    assert_eq!(decoded.x5c, None);
    assert!(decoded.jwk.is_none());
    assert_eq!(decoded.typ.as_deref(), Some("custom-typ"));
}
