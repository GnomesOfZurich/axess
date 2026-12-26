use super::*;
use crate::jwt::encode;
use axess_clock::SignedDuration;
use axess_clock::testing::Shift;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde::Deserialize;
use std::sync::Mutex;

pub(super) fn rsa_keypair() -> (Vec<u8>, JwkSet, String) {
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

pub(super) fn sign(claims: &serde_json::Value, kid: &str, der: &[u8]) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let key = EncodingKey::from_rsa_der(der);
    encode(&header, claims, &key).expect("JWT encode")
}

pub(super) fn handle(jwks: JwkSet) -> Arc<RwLock<JwkSet>> {
    Arc::new(RwLock::new(jwks))
}

fn now_secs() -> i64 {
    axess_clock::testing::MockClock::reference_time().unix_seconds()
}

#[derive(Debug, Deserialize)]
struct WorkloadClaims {
    sub: String,
    #[serde(default)]
    scope: Option<String>,
}

/// Happy path: verifier deserialises into a typed claim struct and
/// surfaces the registered standard claims.
#[tokio::test]
async fn verify_typed_claims_happy_path() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "workload-42",
            "aud": "my-svc",
            "exp": now + 3600,
            "iat": now,
            "scope": "read",
        }),
        &kid,
        &der,
    );

    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc");

    let claims = verifier
        .verify::<WorkloadClaims>(&token)
        .await
        .expect("verify ok");

    assert_eq!(claims.iss.as_deref(), Some("https://idp.example.com"));
    assert_eq!(claims.aud.as_deref(), Some(&["my-svc".to_string()][..]));
    assert_eq!(claims.custom.sub, "workload-42");
    assert_eq!(claims.custom.scope.as_deref(), Some("read"));
}

/// Issuer mismatch is rejected. Pins `with_issuer` against silent
/// no-op mutations.
#[tokio::test]
async fn issuer_mismatch_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "iss": "https://attacker.example.com",
            "sub": "x",
            "aud": "my-svc",
            "exp": now + 3600,
            "iat": now,
        }),
        &kid,
        &der,
    );

    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc");

    let err = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("issuer mismatch must reject");
    assert!(
        matches!(err, JwtError::VerificationFailed(_)),
        "got {err:?}"
    );
}

/// `require_nbf(true)` rejects a token without an `nbf` claim.
#[tokio::test]
async fn missing_nbf_rejected_when_required() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "sub": "x",
            "aud": "my-svc",
            "exp": now + 3600,
            "iat": now,
        }),
        &kid,
        &der,
    );

    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer()
        .require_nbf(true);

    let err = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("missing nbf must reject");
    assert!(
        matches!(err, JwtError::VerificationFailed(_)),
        "got {err:?}"
    );
}

/// Configured `nbf` in the future is rejected even within the
/// default leeway. Pins the leeway plumbing.
#[tokio::test]
async fn nbf_in_future_beyond_leeway_rejected() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "sub": "x",
            "aud": "my-svc",
            "exp": now + 3600,
            "iat": now,
            "nbf": now + 1000, // far beyond leeway
        }),
        &kid,
        &der,
    );

    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer()
        .require_nbf(true);

    let err = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("future nbf must reject");
    assert!(
        matches!(err, JwtError::VerificationFailed(_)),
        "got {err:?}"
    );
}

/// Replay store records the `jti` and rejects a second use of the
/// same token. Pins the replay-store wiring.
#[derive(Default)]
struct InMemReplay {
    seen: Mutex<std::collections::HashSet<String>>,
}

impl JtiReplayStore for InMemReplay {
    fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        _: Duration,
    ) -> impl Future<Output = Result<(), JtiReplayError>> + Send {
        let key = format!("{sender}{jti}");
        let result = {
            let mut seen = self.seen.lock().unwrap();
            if seen.contains(&key) {
                Err(JtiReplayError::already_used(&key))
            } else {
                seen.insert(key);
                Ok(())
            }
        };
        async move { result }
    }
}

#[tokio::test]
async fn replay_store_rejects_second_use() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "sub": "x",
            "aud": "my-svc",
            "exp": now + 3600,
            "iat": now,
            "jti": "tok-1",
        }),
        &kid,
        &der,
    );

    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer()
        .with_replay_store(InMemReplay::default());

    verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("first use ok");
    let err = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("replay must reject");
    assert!(
        matches!(err, JwtError::VerificationFailed(_)),
        "got {err:?}"
    );
}

/// The replay key is the issuer and the `jti` together: two issuers that pick
/// the same `jti` sharing one store do not block each other.
#[tokio::test]
async fn the_same_jti_from_two_issuers_is_not_a_replay() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = |iss: &str| {
        sign(
            &serde_json::json!({
                "iss": iss,
                "sub": "x",
                "aud": "my-svc",
                "exp": now + 3600,
                "iat": now,
                "jti": "tok-1",
            }),
            &kid,
            &der,
        )
    };
    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer()
        .with_replay_store(InMemReplay::default());

    verifier
        .verify::<serde_json::Value>(&token("https://idp-a.example"))
        .await
        .expect("issuer a's token");
    verifier
        .verify::<serde_json::Value>(&token("https://idp-b.example"))
        .await
        .expect("issuer b's token with the same jti is not a replay");
    verifier
        .verify::<serde_json::Value>(&token("https://idp-a.example"))
        .await
        .expect_err("issuer a's token again is a replay");
}

/// Replay store with no `jti` on the token rejects. Without this
/// pin, mistakenly skipping the `jti` claim would silently
/// bypass replay protection.
#[tokio::test]
async fn replay_store_requires_jti() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "sub": "x",
            "aud": "my-svc",
            "exp": now + 3600,
            "iat": now,
            // jti intentionally omitted
        }),
        &kid,
        &der,
    );

    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer()
        .with_replay_store(InMemReplay::default());

    let err = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("missing jti under replay store must reject");
    assert!(
        matches!(err, JwtError::VerificationFailed(_)),
        "got {err:?}"
    );
}

/// DST-driven `exp` validation. With a `MockClock` injected,
/// advancing the clock past `exp + leeway` rejects the token even
/// though wall-clock time hasn't moved. Impossible to write before
/// the injected-clock path landed because `jsonwebtoken`'s internal
/// `exp` check used `SystemTime::now()`.
#[tokio::test]
async fn exp_validation_uses_injected_clock() {
    use axess_clock::testing::MockClock;

    let (der, jwks, kid) = rsa_keypair();
    // Anchor the mock clock at a known wall-clock moment so the
    // token's `exp` claim and the clock's `now` agree.
    let t0 = axess_clock::testing::MockClock::reference_time();
    let exp = t0.unix_seconds() + 100;
    let token = sign(
        &serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "workload-42",
            "aud": "my-svc",
            "exp": exp,
            "iat": t0.unix_seconds(),
        }),
        &kid,
        &der,
    );

    let clock = Arc::new(MockClock::at(t0));
    let verifier = JwtVerifier::new(handle(jwks))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc")
        .with_clock(clock.clone());

    // At t0: valid.
    verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("token must verify at issuance time");

    // Advance well past exp + 60s leeway (default).
    clock.advance_secs(200);
    let err = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("expired token must reject under MockClock advance");
    match err {
        JwtError::VerificationFailed(msg) => {
            assert!(
                msg.contains("expired"),
                "expected 'expired' in error message, got: {msg}"
            );
        }
        other => panic!("expected VerificationFailed, got {other:?}"),
    }

    // Rewind to t0 + 30s (within exp): valid again.
    clock.set(t0.plus(SignedDuration::seconds(30)));
    verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("token must verify within exp window after clock rewind");
}

/// DST-driven `nbf` validation. A token with
/// `nbf` in the future is rejected when the MockClock is set before
/// `nbf - leeway`; advancing the clock past `nbf` makes it valid.
#[tokio::test]
async fn nbf_validation_uses_injected_clock() {
    use axess_clock::testing::MockClock;

    let (der, jwks, kid) = rsa_keypair();
    let t0 = axess_clock::testing::MockClock::reference_time();
    let nbf = t0.unix_seconds() + 300; // not valid until t0 + 5 min
    let exp = nbf + 3600;
    let token = sign(
        &serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "workload-42",
            "aud": "my-svc",
            "nbf": nbf,
            "exp": exp,
            "iat": t0.unix_seconds(),
        }),
        &kid,
        &der,
    );

    let clock = Arc::new(MockClock::at(t0));
    let verifier = JwtVerifier::new(handle(jwks))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc")
        .with_clock(clock.clone());

    // At t0: nbf is 300s in the future, leeway is 60s; reject.
    let err = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("token with future nbf must reject at issuance time");
    match err {
        JwtError::VerificationFailed(msg) => {
            assert!(
                msg.contains("not yet valid"),
                "expected 'not yet valid' in error message, got: {msg}"
            );
        }
        other => panic!("expected VerificationFailed, got {other:?}"),
    }

    // Advance past nbf: valid.
    clock.advance_secs(400);
    verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("token must verify after MockClock advance past nbf");
}

/// The verifier's default policy holds `PS256`, and a policy that leaves it
/// out refuses it by its algorithm.
#[tokio::test]
async fn the_default_policy_verifies_ps256() {
    // Build an RSA keypair, then publish it under `alg: PS256` so
    // the verifier's defense-in-depth alg-vs-JWK match passes when
    // the token header says PS256 too.
    let mut rng = getrandom::SysRng;
    let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
    let public_key = private_key.to_public_key();
    let kid = "ps256-key".to_string();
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
            "alg": "PS256",
            "kid": kid,
            "n": n,
            "e": e,
        }]
    });
    let jwks: JwkSet = serde_json::from_value(jwk_json).expect("JwkSet parse");

    let now = now_secs();
    let claims = serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "workload-42",
        "aud": "my-svc",
        "exp": now + 3600,
        "iat": now,
    });
    let mut header = Header::new(Algorithm::PS256);
    header.kid = Some(kid.clone());
    let signing_key = EncodingKey::from_rsa_der(&private_der);
    let token = encode(&header, &claims, &signing_key).expect("PS256 JWT encode");

    // The default policy verifies it.
    let default_verifier = JwtVerifier::new(handle(jwks.clone()))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc");
    default_verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("PS256 is in the default policy");

    // A policy without PS256 refuses it by its algorithm.
    let rs256_only = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc")
        .with_policy(JwsPolicy::new([Algorithm::RS256]).expect("asymmetric"));
    let err = rs256_only
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("PS256 is outside the policy");
    assert!(
        matches!(err, JwtError::DisallowedAlgorithm(Algorithm::PS256)),
        "expected DisallowedAlgorithm(PS256), got {err:?}"
    );
}

/// `aud` as a JSON Array must round-trip into `VerifiedClaims.aud`
/// preserving every string element. Pins the `Some(Value::Array(arr))`
/// match arm; without it, multi-audience tokens would silently collapse
/// to `None` and any policy that branches on `aud.contains("my-svc")`
/// would fail open or closed unexpectedly.
#[tokio::test]
async fn aud_array_round_trips_into_verified_claims() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "u",
            "aud": ["other-rp", "my-svc", "third"],
            "exp": now + 3600,
            "iat": now,
        }),
        &kid,
        &der,
    );

    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc");
    let claims = verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("verify ok");
    let aud = claims.aud.expect("aud must be Some for array form");
    assert!(
        aud.contains(&"my-svc".to_string()) && aud.contains(&"other-rp".to_string()),
        "Array aud must preserve every string element (kills `delete Array arm`)"
    );
}

/// `compute_replay_ttl` holds a `jti` for as long as the verifier would
/// still take the token: `exp + skew - now`, floored at zero. Pins the
/// subtraction, the skew term, the floor, and the no-exp fallback:
/// - `replace compute_replay_ttl -> Default::default()` (Duration::ZERO),
/// - `(exp - now) → (exp + now)` (would yield ~2*now ≈ 4e9 seconds),
/// - dropping the skew (a token presented in the leeway window would be
///   forgotten while still accepted, so its replay would pass).
#[test]
fn compute_replay_ttl_covers_the_leeway_window() {
    use axess_clock::Timestamp;
    use axess_clock::testing::MockClock;

    let now: i64 = 1_700_000_000;
    let clock = MockClock::at(Timestamp::from_unix_seconds(now).unwrap());
    let skew = Duration::from_secs(60);

    // 900 seconds in the future → TTL = 960s (exp + skew - now).
    assert_eq!(
        compute_replay_ttl(Some(now + 900), skew, &clock),
        Duration::from_secs(961),
        "TTL must equal `exp + skew - now`, plus the last accepted second"
    );

    // Expired 10 s ago but inside the 60 s leeway: the verifier still
    // accepts it for 50 s, so the jti must be held for 50 s, not 0.
    assert_eq!(
        compute_replay_ttl(Some(now - 10), skew, &clock),
        Duration::from_secs(51),
        "a token inside the leeway window is still replayable and must be remembered"
    );

    // In the last accepted second (exp + skew == now) the token is still
    // accepted, so it must be remembered for at least that second.
    assert_eq!(
        compute_replay_ttl(Some(now - 60), skew, &clock),
        Duration::from_secs(1),
        "the last accepted second must not have a zero TTL"
    );

    // Past the leeway window clamps to 0.
    assert_eq!(
        compute_replay_ttl(Some(now - 100), skew, &clock),
        Duration::ZERO,
        "exp + skew in the past must clamp TTL to zero"
    );

    // Without skew the TTL runs to `exp`, its last accepted second included.
    assert_eq!(
        compute_replay_ttl(Some(now + 900), Duration::ZERO, &clock),
        Duration::from_secs(901)
    );

    // Missing exp is held for the fallback day, never forgotten at once.
    assert_eq!(
        compute_replay_ttl(None, skew, &clock),
        Duration::from_secs(24 * 60 * 60)
    );
}

/// The pins are visible to a resolver that wants to insist on them.
#[test]
fn the_pins_are_reported() {
    let (_, jwks, _) = rsa_keypair();
    let bare = JwtVerifier::new(handle(jwks.clone())).with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    assert!(!bare.has_issuer() && !bare.has_audience());
    let pinned = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_issuer("https://idp.example.com")
        .with_audience("svc");
    assert!(pinned.has_issuer() && pinned.has_audience());
    // Keeping the pins across the replay-store type change.
    let with_store = pinned.with_replay_store(NoReplay);
    assert!(with_store.has_issuer() && with_store.has_audience());
}

/// What a verifier was built with reads back: a resolver refuses one by it,
/// and a caller that depends on single use refuses a store that keeps
/// nothing.
#[test]
fn the_policy_the_waiver_the_skew_and_the_replay_store_are_reported() {
    let bare = JwtVerifier::new(handle(JwkSet { keys: vec![] }));
    assert_eq!(bare.policy(), &JwsPolicy::default());
    assert_eq!(bare.clock_skew(), Duration::from_secs(60));
    assert!(!bare.allows_any_issuer());

    let set = bare
        .with_policy(JwsPolicy::cnsa_transition())
        .with_clock_skew(Duration::from_secs(5))
        .allow_any_issuer();
    assert_eq!(set.policy(), &JwsPolicy::cnsa_transition());
    assert_eq!(set.clock_skew(), Duration::from_secs(5));
    assert!(set.allows_any_issuer());

    assert!(!NoReplay.records());
    assert!(
        InMemReplay::default().records(),
        "a store records unless it says otherwise"
    );
}

/// A verifier with no audience pin and no waiver refuses every token, since a
/// token minted for another service of the same issuer would otherwise
/// verify; the waiver and the pin each lift the refusal.
#[tokio::test]
async fn a_missing_audience_pin_refuses_unless_waived() {
    let (der, jwks, kid) = rsa_keypair();
    let claims = serde_json::json!({
        "sub": "s",
        "exp": now_secs() + 300,
    });
    let token = sign(&claims, &kid, &der);

    let bare = JwtVerifier::new(handle(jwks.clone())).with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    let err = bare
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("no audience decision, no verification");
    assert!(err.to_string().contains("audience"), "{err}");

    let waived = JwtVerifier::new(handle(jwks.clone()))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .allow_any_audience()
        .allow_any_issuer();
    waived.verify::<serde_json::Value>(&token).await.unwrap();

    let pinned = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("svc")
        .allow_any_issuer();
    let mut with_aud = claims;
    with_aud["aud"] = serde_json::json!("svc");
    pinned
        .verify::<serde_json::Value>(&sign(&with_aud, &kid, &der))
        .await
        .unwrap();
}

/// A correctly signed token over the size limit is refused: the limit
/// applies to the verifier (and so to the JWT-SVID resolver built on it), not
/// only to the claim helper.
#[tokio::test]
async fn an_oversized_signed_token_is_refused() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let token = sign(
        &serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "workload-42",
            "aud": "my-svc",
            "exp": now + 3600,
            "padding": "p".repeat(crate::jwt::claims::MAX_JWT_BYTES),
        }),
        &kid,
        &der,
    );
    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer();
    let err = verifier.verify::<WorkloadClaims>(&token).await.unwrap_err();
    assert!(matches!(err, JwtError::TooLarge { .. }), "{err:?}");
}

/// A verifier with no issuer pin and no waiver refuses every token, since a
/// token signed by any key in the set would verify whatever it names as its
/// issuer; the waiver and the pin each lift the refusal.
#[tokio::test]
async fn a_missing_issuer_pin_refuses_unless_waived() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign(
        &serde_json::json!({
            "iss": "https://any.example.com",
            "sub": "s",
            "aud": "svc",
            "exp": now_secs() + 300,
        }),
        &kid,
        &der,
    );

    let bare = JwtVerifier::new(handle(jwks.clone()))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("svc");
    let err = bare
        .verify::<serde_json::Value>(&token)
        .await
        .expect_err("no issuer decision, no verification");
    assert!(err.to_string().contains("issuer"), "{err}");

    let waived = JwtVerifier::new(handle(jwks.clone()))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("svc")
        .allow_any_issuer();
    waived.verify::<serde_json::Value>(&token).await.unwrap();

    let pinned = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("svc")
        .with_issuer("https://any.example.com");
    pinned.verify::<serde_json::Value>(&token).await.unwrap();
}

// ── The JOSE `typ` header ─────────────────────────────────────────────────

/// A token signed with `typ` as its header type (`None`: no `typ`).
fn sign_typed(claims: &serde_json::Value, kid: &str, der: &[u8], typ: Option<&str>) -> String {
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid.to_string());
    header.typ = typ.map(str::to_string);
    encode(&header, claims, &EncodingKey::from_rsa_der(der)).expect("JWT encode")
}

fn typed_claims() -> serde_json::Value {
    serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "workload-42",
        "aud": "my-svc",
        "exp": now_secs() + 3600,
    })
}

fn pinned(jwks: JwkSet) -> JwtVerifier {
    JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_issuer("https://idp.example.com")
        .with_audience("my-svc")
}

/// With a type required, the header type must be that one: compared without
/// regard to case, and with a leading `application/` dropped (RFC 7515
/// section 4.1.9), on both sides.
#[tokio::test]
async fn a_required_typ_accepts_the_same_media_type_however_it_is_written() {
    let (der, jwks, kid) = rsa_keypair();
    for expected in ["at+jwt", "application/at+jwt", "AT+JWT"] {
        let verifier = pinned(jwks.clone()).with_typ(expected);
        for sent in [
            "at+jwt",
            "AT+JWT",
            "application/at+jwt",
            "Application/AT+jwt",
        ] {
            let token = sign_typed(&typed_claims(), &kid, &der, Some(sent));
            verifier
                .verify::<serde_json::Value>(&token)
                .await
                .unwrap_or_else(|e| panic!("{sent} against {expected}: {e}"));
        }
    }
}

/// A token of another kind from the same issuer and key is refused: an ID
/// token, a logout token and a DPoP proof are not access tokens, and a token
/// with no `typ` is not one that says it is.
#[tokio::test]
async fn a_required_typ_refuses_every_other_type_and_a_missing_one() {
    let (der, jwks, kid) = rsa_keypair();
    let verifier = pinned(jwks).with_typ("at+jwt");
    for sent in [
        Some("JWT"),
        Some("logout+jwt"),
        Some("dpop+jwt"),
        Some("application/jwt"),
        Some("at+jwt+extra"),
        Some(""),
        None,
    ] {
        let token = sign_typed(&typed_claims(), &kid, &der, sent);
        let err = verifier
            .verify::<serde_json::Value>(&token)
            .await
            .expect_err("a token of another type is refused");
        assert!(
            matches!(&err, JwtError::VerificationFailed(m) if m.contains("typ")),
            "{sent:?}: {err}"
        );
    }
}

/// Without `with_typ` the header type is not looked at, as before.
#[tokio::test]
async fn without_a_required_typ_any_type_is_accepted() {
    let (der, jwks, kid) = rsa_keypair();
    let verifier = pinned(jwks);
    for sent in [Some("JWT"), Some("logout+jwt"), None] {
        let token = sign_typed(&typed_claims(), &kid, &der, sent);
        verifier
            .verify::<serde_json::Value>(&token)
            .await
            .unwrap_or_else(|e| panic!("{sent:?}: {e}"));
    }
}

/// The required type is reported as it was set, and kept across the
/// replay-store type change; a verifier without one reports none.
#[test]
fn the_required_typ_is_reported() {
    let (_, jwks, _) = rsa_keypair();
    assert_eq!(pinned(jwks.clone()).expected_typ(), None);
    let typed = pinned(jwks).with_typ("at+jwt");
    assert_eq!(typed.expected_typ(), Some("at+jwt"));
    assert_eq!(
        typed.with_replay_store(NoReplay).expected_typ(),
        Some("at+jwt")
    );
}

/// Under the CNSA transition policy the verifier refuses an `ES256` token by
/// its algorithm and an `RS384` token whose key has 2048 bits by its key;
/// the same `RS384` token verifies under the default policy.
#[tokio::test]
async fn cnsa_transition_refuses_es256_and_a_2048_bit_rs384_key() {
    let (der, mut jwks, kid) = rsa_keypair();
    jwks.keys[0].common.key_algorithm = None;
    let now = now_secs();
    let claims = serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "workload-42",
        "aud": "my-svc",
        "exp": now + 3600,
        "iat": now,
    });
    let mut header = Header::new(Algorithm::RS384);
    header.kid = Some(kid.clone());
    let rs384 = encode(&header, &claims, &EncodingKey::from_rsa_der(&der)).expect("JWT encode");
    let es256 = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::json!({"alg": "ES256", "kid": kid}).to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string()),
        URL_SAFE_NO_PAD.encode([0u8; 64])
    );
    let verifier = |policy: JwsPolicy| {
        JwtVerifier::new(handle(jwks.clone()))
            .with_clock(std::sync::Arc::new(
                axess_clock::testing::MockClock::at_reference(),
            ))
            .with_issuer("https://idp.example.com")
            .with_audience("my-svc")
            .with_policy(policy)
    };
    let cnsa = verifier(JwsPolicy::cnsa_transition());

    let result = cnsa.verify::<serde_json::Value>(&rs384).await;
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
    let result = cnsa.verify::<serde_json::Value>(&es256).await;
    assert!(
        matches!(result, Err(JwtError::DisallowedAlgorithm(Algorithm::ES256))),
        "{result:?}"
    );
    verifier(JwsPolicy::default())
        .verify::<serde_json::Value>(&rs384)
        .await
        .expect("2048 bits meet the default floor");
}

/// A token of another kind handed to the SVID resolver is refused before its
/// `jti` is spent: whoever it is for can still use it.
#[cfg(feature = "jwt-svid")]
#[tokio::test]
async fn an_svid_check_does_not_spend_the_jti_of_another_kind_of_token() {
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    header.typ = Some("at+jwt".to_owned());
    let claims = serde_json::json!({
        "sub": "x",
        "aud": "my-svc",
        "exp": now + 3600,
        "iat": now,
        "jti": "tok-1",
    });
    let token = encode(&header, &claims, &EncodingKey::from_rsa_der(&der)).expect("encode");
    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer()
        .with_replay_store(InMemReplay::default());

    verifier
        .verify_for_svid::<serde_json::Value>(&token, &[Algorithm::RS256])
        .await
        .expect_err("not an SVID");
    verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("its first use");
}

/// So is one that does not hold the claims the caller asks for: the caller
/// cannot use it, and another verifier on the same replay store can.
#[tokio::test]
async fn a_token_without_the_callers_claims_does_not_spend_its_jti() {
    #[derive(Debug, serde::Deserialize)]
    struct Order {
        order: u64,
    }
    let (der, jwks, kid) = rsa_keypair();
    let now = now_secs();
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(kid);
    let claims = serde_json::json!({
        "sub": "x",
        "aud": "my-svc",
        "exp": now + 3600,
        "iat": now,
        "jti": "tok-1",
        "order": "not a number",
    });
    let token = encode(&header, &claims, &EncodingKey::from_rsa_der(&der)).expect("encode");
    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(std::sync::Arc::new(
            axess_clock::testing::MockClock::at_reference(),
        ))
        .with_audience("my-svc")
        .allow_any_issuer()
        .with_replay_store(InMemReplay::default());

    let refused = verifier.verify::<Order>(&token).await;
    assert!(refused.map(|claims| claims.custom.order).is_err());
    verifier
        .verify::<serde_json::Value>(&token)
        .await
        .expect("its first use");
}

/// The claims type needs no bound of its own for the check to run on a
/// spawned task.
#[tokio::test]
async fn the_check_is_send_whatever_the_claims_are() {
    #[derive(serde::Deserialize)]
    struct Local(std::marker::PhantomData<*const ()>);
    fn is_send<T: Send>(future: T) -> T {
        future
    }
    let (_, jwks, _) = rsa_keypair();
    let verifier = JwtVerifier::new(handle(jwks))
        .allow_any_audience()
        .allow_any_issuer();
    assert!(is_send(verifier.verify::<Local>("no token")).await.is_err());
}
