//! The bounds a verifier puts on the tokens it takes: the type an access
//! token carries, a longest lifetime, the sender a replay store records a
//! `jti` under, and the keys a token without a `kid` is tried against.

use super::tests::{handle, rsa_keypair, sign};
use super::*;
use crate::jwt::encode;
use axess_clock::testing::MockClock;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use std::sync::Mutex;

const ISS: &str = "https://idp.example.com";
const AUD: &str = "example-api";

fn now() -> i64 {
    MockClock::reference_time().unix_seconds()
}

fn at_reference() -> Arc<dyn Clock> {
    Arc::new(MockClock::at_reference())
}

/// Claims of `ISS` for `AUD` with `exp`, an `iat` when given, and `jti`.
fn claims(exp: Option<i64>, iat: Option<i64>, jti: &str) -> serde_json::Value {
    let mut claims =
        serde_json::json!({ "iss": ISS, "sub": "workload-42", "aud": AUD, "jti": jti });
    if let Some(exp) = exp {
        claims["exp"] = exp.into();
    }
    if let Some(iat) = iat {
        claims["iat"] = iat.into();
    }
    claims
}

/// A verifier built for access tokens requires the type RFC 9068 gives
/// them: a token typed `JWT`, or with no type, is refused by its type, and
/// the same token typed `at+jwt` verifies.
#[tokio::test]
async fn an_access_token_verifier_refuses_a_token_typed_jwt() {
    let (der, jwks, kid) = rsa_keypair();
    let verifier = JwtVerifier::access_token(handle(jwks))
        .with_clock(at_reference())
        .with_issuer(ISS)
        .with_audience(AUD);
    assert_eq!(verifier.expected_typ(), Some("at+jwt"));
    let typed = |typ: Option<&str>| {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.clone());
        header.typ = typ.map(str::to_string);
        let body = claims(Some(now() + 300), Some(now()), "tok-1");
        encode(&header, &body, &EncodingKey::from_rsa_der(&der)).expect("JWT encode")
    };
    for sent in [Some("JWT"), None] {
        let err = verifier
            .verify::<serde_json::Value>(&typed(sent))
            .await
            .expect_err("a token of another type is no access token");
        assert!(
            matches!(&err, JwtError::VerificationFailed(m) if m.contains("typ")),
            "{sent:?}: {err}"
        );
    }
    verifier
        .verify::<serde_json::Value>(&typed(Some("at+jwt")))
        .await
        .expect("an access token");
}

async fn verified(
    verifier: &JwtVerifier,
    claims: &serde_json::Value,
    kid: &str,
    der: &[u8],
) -> Result<VerifiedClaims<serde_json::Value>, JwtError> {
    verifier.verify(&sign(claims, kid, der)).await
}

/// With a longest lifetime set, a token whose `exp` lies further than that
/// after now, or further after its own `iat`, is refused by name, and so is
/// a token with no `exp` though `exp` is not required. A token within the
/// lifetime verifies, the bound itself included.
#[tokio::test]
async fn a_token_past_the_longest_lifetime_is_refused() {
    let (der, jwks, kid) = rsa_keypair();
    let lifetime = Duration::from_secs(300);
    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(at_reference())
        .with_issuer(ISS)
        .with_audience(AUD)
        .require_exp(false)
        .with_max_lifetime(lifetime);
    assert_eq!(verifier.max_lifetime(), Some(lifetime));
    let t = now();
    for within in [
        claims(Some(t + 300), Some(t), "a"),
        claims(Some(t + 300), None, "b"),
        claims(Some(t + 100), Some(t - 200), "c"),
    ] {
        assert!(
            verified(&verifier, &within, &kid, &der).await.is_ok(),
            "{within}"
        );
    }
    for past in [
        claims(Some(t + 301), None, "d"),
        claims(Some(t + 301), Some(t), "e"),
        claims(Some(t + 100), Some(t - 201), "f"),
        claims(None, Some(t), "g"),
    ] {
        let err = verified(&verifier, &past, &kid, &der)
            .await
            .expect_err("a token valid for longer than the verifier takes");
        assert!(
            matches!(&err, JwtError::VerificationFailed(m) if m.contains("lifetime")),
            "{past}: {err}"
        );
    }
    let unbounded = JwtVerifier::new(handle(rsa_keypair().1));
    assert_eq!(unbounded.max_lifetime(), None);
}

/// What a store was asked to record: the sender, the `jti` and the time.
#[derive(Clone, Default)]
struct Asked(Arc<Mutex<Vec<(String, String, Duration)>>>);

impl JtiReplayStore for Asked {
    async fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> Result<(), JtiReplayError> {
        self.0
            .lock()
            .unwrap()
            .push((sender.to_owned(), jti.to_owned(), ttl));
        Ok(())
    }
}

/// A verifier records a token's `jti` with the token's issuer as its
/// sender, the issuer's length before it so the sender ends where the `jti`
/// begins, for as long as the token is accepted. A store that bounds each
/// sender's share so bounds each issuer's.
#[tokio::test]
async fn a_jti_is_recorded_under_its_issuer_as_the_sender() {
    let (der, jwks, kid) = rsa_keypair();
    let asked = Asked::default();
    let verifier = JwtVerifier::new(handle(jwks))
        .with_clock(at_reference())
        .with_audience(AUD)
        .allow_any_issuer()
        .with_replay_store(asked.clone());
    let t = now();
    let mut other = claims(Some(t + 300), Some(t), "tok-1");
    other["iss"] = "https://idp-b.example.com".into();
    for body in [claims(Some(t + 300), Some(t), "tok-1"), other] {
        verifier
            .verify::<serde_json::Value>(&sign(&body, &kid, &der))
            .await
            .expect("recorded");
    }
    let skew = 60;
    let ttl = Duration::from_secs(300 + skew + 1);
    assert_eq!(
        asked.0.lock().unwrap().as_slice(),
        &[
            (format!("{}:{ISS}", ISS.len()), "tok-1".to_owned(), ttl),
            (
                "25:https://idp-b.example.com".to_owned(),
                "tok-1".to_owned(),
                ttl
            ),
        ]
    );
}

/// A token without a `kid` is verified against each key of the verifier's
/// set, and a set rotated in place is the one the next such token meets.
#[cfg(feature = "jwt-svid")]
#[tokio::test]
async fn a_token_without_a_kid_is_verified_against_the_set_in_force() {
    let (der, set, _) = rsa_keypair();
    let (rotated_der, rotated, _) = rsa_keypair();
    let jwks = handle(set);
    let verifier = JwtVerifier::new(jwks.clone())
        .with_clock(at_reference())
        .with_issuer(ISS)
        .with_audience(AUD);
    let keyless = |der: &[u8], jti: &str| {
        let body = claims(Some(now() + 300), Some(now()), jti);
        encode(
            &Header::new(Algorithm::RS256),
            &body,
            &EncodingKey::from_rsa_der(der),
        )
        .expect("JWT encode")
    };
    let verify = |token: String| {
        let verifier = &verifier;
        async move {
            verifier
                .verify_for_svid::<serde_json::Value>(&token, &[Algorithm::RS256])
                .await
        }
    };
    verify(keyless(&der, "a"))
        .await
        .expect("verified under the first set");
    *jwks.write().unwrap() = rotated;
    verify(keyless(&rotated_der, "b"))
        .await
        .expect("verified under the rotated set");
    assert!(
        verify(keyless(&der, "c")).await.is_err(),
        "a token of the replaced key is refused once the set rotated"
    );
}
