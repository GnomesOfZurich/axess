//! `tests`: the unit tests of `bearer.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;

// ── extract_bearer_token ────────────────────────────────────────���────

#[test]
fn extract_bearer_token_valid() {
    assert_eq!(
        extract_bearer_token(Some("Bearer eyJhbGciOiJSUzI1NiJ9.abc.def")).unwrap(),
        Some("eyJhbGciOiJSUzI1NiJ9.abc.def")
    );
}

#[test]
fn extract_bearer_token_missing_header() {
    assert_eq!(extract_bearer_token(None).unwrap(), None);
}

#[test]
fn extract_bearer_token_wrong_scheme() {
    assert_eq!(
        extract_bearer_token(Some("Basic dXNlcjpwYXNz")).unwrap(),
        None
    );
}

/// A header that names the scheme and carries no token is malformed, not
/// absent: it is refused rather than served as anonymous.
#[test]
fn a_bearer_header_without_a_token_is_refused() {
    let config = BearerConfig::new(Vec::new()).with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    for header in ["Bearer", "Bearer ", "Bearer   ", "bearer\t", "Bearer\t\t "] {
        assert!(
            matches!(
                validate_bearer_token(Some(header), &config),
                Err(BearerError::InvalidToken(_))
            ),
            "{header:?}"
        );
    }
}

/// A tab between the scheme and the token is whitespace, not part of the
/// scheme, so the token is read (and judged) rather than the header ignored.
#[test]
fn a_tab_after_the_scheme_separates_the_token() {
    let config = BearerConfig::new(Vec::new()).with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    assert!(matches!(
        validate_bearer_token(Some("Bearer\tnot.a.jwt!"), &config),
        Err(BearerError::InvalidToken(_))
    ));
}

#[tokio::test]
async fn the_check_answers_401_for_a_bearer_header_without_a_token() {
    for header in ["Bearer", "Bearer ", "Bearer   "] {
        let res = through_check(
            header,
            BearerConfig::new(Vec::new()).with_clock(std::sync::Arc::new(
                axess_clock::testing::MockClock::at_reference(),
            )),
        )
        .await;
        assert_eq!(
            res.status(),
            axum::http::StatusCode::UNAUTHORIZED,
            "{header:?}"
        );
    }
}

#[test]
fn extract_bearer_token_no_space_after_bearer() {
    assert_eq!(extract_bearer_token(Some("Bearertoken")).unwrap(), None);
}

// ── validate_bearer_token ────────────────────────────────────────────

fn rsa_keypair() -> (Vec<u8>, JwkSet, String) {
    rsa_keypair_for(2048, "RS256")
}

/// An RSA key of `bits` in PKCS#1 DER, and a key set publishing it for
/// `alg`.
fn rsa_keypair_for(bits: usize, alg: &str) -> (Vec<u8>, JwkSet, String) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use rsa::PrivateKey as RsaPrivateKey;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;

    let mut rng = getrandom::SysRng;
    let private_key = RsaPrivateKey::new(&mut rng, bits).expect("key generation");
    let public_key = private_key.to_public_key();
    let kid = "test-kid-bearer".to_string();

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
            "alg": alg,
            "kid": kid,
            "n": n,
            "e": e,
        }]
    });
    let jwks: JwkSet = serde_json::from_value(jwk_json).expect("JwkSet parse");
    (private_der, jwks, kid)
}

fn sign_jwt(private_der: &[u8], kid: &str, claims: &serde_json::Value) -> String {
    sign_jwt_under(jsonwebtoken::Algorithm::RS256, private_der, kid, claims)
}

/// A JWT over `claims` signed under `alg` with the RSA key `private_der`.
fn sign_jwt_under(
    alg: jsonwebtoken::Algorithm,
    private_der: &[u8],
    kid: &str,
    claims: &serde_json::Value,
) -> String {
    use crate::jwt::encode;
    use jsonwebtoken::{EncodingKey, Header};
    let key = EncodingKey::from_rsa_der(private_der);
    let mut header = Header::new(alg);
    header.kid = Some(kid.to_string());
    encode(&header, claims, &key).expect("JWT encode")
}

fn make_config(jwks: JwkSet) -> BearerConfig {
    BearerConfig::new(vec![
        BearerIssuerConfig::new("https://accounts.example.com", "my-service", Arc::new(jwks))
            .with_extra_claims(["namespace"]),
    ])
    .with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ))
}

fn valid_claims() -> serde_json::Value {
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    serde_json::json!({
        "iss": "https://accounts.example.com",
        "sub": "spiffe://cluster.local/ns/default/sa/worker",
        "aud": "my-service",
        "exp": now + 300,
        "iat": now,
        "namespace": "production"
    })
}

#[test]
fn valid_bearer_token_produces_workload_identity() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let claims = valid_claims();
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let result = validate_bearer_token(Some(&header), &config).unwrap();
    let identity = result.expect("should produce identity");

    assert_eq!(
        identity.subject(),
        "spiffe://cluster.local/ns/default/sa/worker"
    );
    assert_eq!(identity.issuer(), "https://accounts.example.com");
    assert_eq!(identity.audiences(), ["my-service"]);
    assert_eq!(
        identity.claims(),
        HashMap::from([("namespace".to_string(), "production".to_string())])
    );
}

/// A verified workload serialises as the identity of earlier releases did:
/// the four values read from its token, under their names, and nothing
/// else.
#[test]
fn a_verified_workload_serialises_its_claims_under_their_names() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let token = sign_jwt(&private_der, &kid, &valid_claims());
    let header = format!("Bearer {token}");
    let workload = validate_bearer_token(Some(&header), &config)
        .expect("validates")
        .expect("a bearer token is present");

    assert_eq!(
        serde_json::to_value(&workload).expect("serialises"),
        serde_json::json!({
            "subject": "spiffe://cluster.local/ns/default/sa/worker",
            "issuer": "https://accounts.example.com",
            "audiences": ["my-service"],
            "claims": { "namespace": "production" },
        })
    );
}

#[test]
fn no_authorization_header_returns_none() {
    let config = make_config(JwkSet { keys: vec![] });
    let result = validate_bearer_token(None, &config).unwrap();
    assert!(result.is_none());
}

#[test]
fn untrusted_issuer_returns_error() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let mut claims = valid_claims();
    claims["iss"] = serde_json::json!("https://evil.example.com");
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let result = validate_bearer_token(Some(&header), &config);
    assert!(matches!(result, Err(BearerError::UntrustedIssuer(_))));
}

#[test]
fn missing_sub_claim_returns_error() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "iss": "https://accounts.example.com",
        "aud": "my-service",
        "exp": now + 300,
        "iat": now,
    });
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let result = validate_bearer_token(Some(&header), &config);
    assert!(matches!(result, Err(BearerError::MissingSubject)));
}

#[test]
fn array_aud_claim_populates_all_audiences() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "iss": "https://accounts.example.com",
        "sub": "worker",
        "aud": ["my-service", "other-service"],
        "exp": now + 300,
        "iat": now,
    });
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let identity = validate_bearer_token(Some(&header), &config)
        .expect("array aud should validate")
        .expect("identity must be produced");
    assert_eq!(
        identity.audiences,
        vec!["my-service".to_string(), "other-service".to_string()],
        "array aud claim must populate audiences in order"
    );
}

#[test]
fn wrong_audience_returns_jwt_error() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "iss": "https://accounts.example.com",
        "sub": "worker",
        "aud": "wrong-service",
        "exp": now + 300,
        "iat": now,
    });
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let result = validate_bearer_token(Some(&header), &config);
    assert!(matches!(result, Err(BearerError::Jwt(_))));
}

#[test]
fn expired_token_returns_jwt_error() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "iss": "https://accounts.example.com",
        "sub": "worker",
        "aud": "my-service",
        "exp": now - 300,
        "iat": now - 600,
    });
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let result = validate_bearer_token(Some(&header), &config);
    assert!(matches!(result, Err(BearerError::Jwt(_))));
}

#[test]
fn garbage_token_returns_invalid_token() {
    let config = make_config(JwkSet { keys: vec![] });
    let result = validate_bearer_token(Some("Bearer not.a.jwt!"), &config);
    assert!(matches!(result, Err(BearerError::InvalidToken(_))));
}

#[test]
fn missing_iss_claim_returns_error() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "sub": "worker",
        "aud": "my-service",
        "exp": now + 300,
        "iat": now,
    });
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let result = validate_bearer_token(Some(&header), &config);
    assert!(matches!(result, Err(BearerError::MissingIssuer)));
}

#[test]
fn extra_claims_only_captures_configured_keys() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "iss": "https://accounts.example.com",
        "sub": "worker",
        "aud": "my-service",
        "exp": now + 300,
        "iat": now,
        "namespace": "staging",
        "secret_field": "should-not-appear"
    });
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let identity = validate_bearer_token(Some(&header), &config)
        .unwrap()
        .unwrap();
    assert_eq!(
        identity.claims.get("namespace"),
        Some(&"staging".to_string())
    );
    assert!(!identity.claims.contains_key("secret_field"));
}

// ── injected clock ───────────────────────────────────────────────────

/// 2020-09-13T12:26:40Z, years before any real wall clock this suite runs on.
const MOCK_EPOCH: i64 = 1_600_000_000;

fn mock_clock() -> Arc<axess_clock::testing::MockClock> {
    use axess_clock::Timestamp;
    Arc::new(axess_clock::testing::MockClock::at(
        Timestamp::from_unix_seconds(MOCK_EPOCH).unwrap(),
    ))
}

fn claims_expiring_at(exp: i64) -> serde_json::Value {
    serde_json::json!({
        "iss": "https://accounts.example.com",
        "sub": "worker",
        "aud": "my-service",
        "exp": exp,
        "nbf": exp - 300,
    })
}

#[test]
fn token_is_judged_against_the_injected_clock_not_the_wall_clock() {
    let (private_der, jwks, kid) = rsa_keypair();
    let clock = mock_clock();
    let config = make_config(jwks).with_clock(clock.clone());
    // `exp` is years in the real past: the wall clock would call it expired.
    let token = sign_jwt(&private_der, &kid, &claims_expiring_at(MOCK_EPOCH + 300));
    let header = format!("Bearer {token}");

    let identity = validate_bearer_token(Some(&header), &config)
        .expect("a token inside its life on the injected clock is accepted")
        .expect("identity");
    assert_eq!(identity.subject, "worker");

    // Past `exp` plus the 60 s default leeway.
    clock.advance_secs(300 + 61);
    let result = validate_bearer_token(Some(&header), &config);
    assert!(
        matches!(&result, Err(BearerError::Jwt(e)) if e.to_string().contains("token expired")),
        "advancing the injected clock past exp must expire the token: {result:?}"
    );
}

#[test]
fn nbf_is_judged_against_the_injected_clock() {
    let (private_der, jwks, kid) = rsa_keypair();
    let clock = mock_clock();
    let config = make_config(jwks).with_clock(clock.clone());
    let mut claims = claims_expiring_at(MOCK_EPOCH + 3600);
    claims["nbf"] = serde_json::json!(MOCK_EPOCH + 600);
    let header = format!("Bearer {}", sign_jwt(&private_der, &kid, &claims));

    let early = validate_bearer_token(Some(&header), &config);
    assert!(
        matches!(&early, Err(BearerError::Jwt(e)) if e.to_string().contains("not yet valid")),
        "nbf in the injected future must be refused: {early:?}"
    );

    clock.advance_secs(600);
    assert!(
        validate_bearer_token(Some(&header), &config)
            .unwrap()
            .is_some()
    );
}

#[test]
fn the_check_s_clock_replaces_the_configured_clock() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let token = sign_jwt(&private_der, &kid, &claims_expiring_at(MOCK_EPOCH + 300));
    let header = format!("Bearer {token}");

    assert!(
        validate_bearer_token(Some(&header), &config).is_err(),
        "the default system clock sees this token as long expired"
    );
    let check = BearerTokenCheck::new(config).with_clock(mock_clock());
    assert!(
        validate_bearer_token(Some(&header), &check.config)
            .unwrap()
            .is_some()
    );
}

// ── the check's answer ───────────────────────────────────────────────

/// The check's answer to a request whose `Authorization` header is
/// `value`: its refusal, or `200` and whether it found a workload.
fn checked(
    value: axum::http::HeaderValue,
    config: BearerConfig,
) -> (axum::response::Response, bool) {
    use axum::response::IntoResponse;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(axum::http::header::AUTHORIZATION, value);
    match BearerTokenCheck::new(config).verify(&headers) {
        Ok(workload) => (
            axum::http::StatusCode::OK.into_response(),
            workload.is_some(),
        ),
        Err(refused) => (refused.into_response(), false),
    }
}

async fn through_check(authorization: &str, config: BearerConfig) -> axum::response::Response {
    checked(
        axum::http::HeaderValue::from_str(authorization).unwrap(),
        config,
    )
    .0
}

/// Whatever check failed, the client sees the same fixed body and challenge,
/// so the response is no probe for which of kid, audience or lifetime was
/// wrong; the reason is only in the log.
#[tokio::test]
async fn every_rejection_answers_with_the_same_fixed_body() {
    let (der, jwks, kid) = rsa_keypair();
    let mut wrong_aud = valid_claims();
    wrong_aud["aud"] = serde_json::json!("another-service");
    let mut expired = valid_claims();
    expired["exp"] =
        serde_json::json!(axess_clock::testing::MockClock::reference_time().unix_seconds() - 3600);

    let mut bodies = Vec::new();
    for token in [
        sign_jwt(&der, &kid, &wrong_aud),
        sign_jwt(&der, &kid, &expired),
        sign_jwt(&der, "unknown-kid", &valid_claims()),
        "not.a.jwt".to_owned(),
    ] {
        let res = through_check(&format!("Bearer {token}"), make_config(jwks.clone())).await;
        assert_eq!(res.status(), axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.headers()[axum::http::header::WWW_AUTHENTICATE],
            r#"Bearer error="invalid_token""#
        );
        let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
        bodies.push(String::from_utf8(body.to_vec()).unwrap());
    }
    assert!(
        bodies.iter().all(|b| b == r#"{"error":"invalid_token"}"#),
        "{bodies:?}"
    );
}

/// The constructor requires an audience and the token must carry it.
#[test]
fn the_issuer_constructor_pins_an_audience() {
    let (der, jwks, kid) = rsa_keypair();
    let config = BearerConfig::new(vec![
        BearerIssuerConfig::new("https://accounts.example.com", "my-service", Arc::new(jwks))
            .with_extra_claims(["namespace"]),
    ])
    .with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    let header = format!("Bearer {}", sign_jwt(&der, &kid, &valid_claims()));
    let identity = validate_bearer_token(Some(&header), &config)
        .unwrap()
        .unwrap();
    assert_eq!(
        identity.claims.get("namespace").map(String::as_str),
        Some("production")
    );
    let mut other = valid_claims();
    other["aud"] = serde_json::json!("elsewhere");
    let header = format!("Bearer {}", sign_jwt(&der, &kid, &other));
    assert!(validate_bearer_token(Some(&header), &config).is_err());
}

/// Skipping the audience check is an explicit, loudly named choice. A
/// token for another audience is refused unless the issuer was built with
/// `BearerIssuerConfig::any_audience_dangerous`.
#[test]
fn any_audience_is_an_explicit_dangerous_choice() {
    let (private_der, jwks, kid) = rsa_keypair();
    let jwks = Arc::new(jwks);
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "iss": "https://accounts.example.com",
        "sub": "worker",
        "aud": "some-other-service",
        "exp": now + 300,
        "iat": now,
    });
    let header = format!("Bearer {}", sign_jwt(&private_der, &kid, &claims));

    let pinned = BearerConfig::new(vec![BearerIssuerConfig::new(
        "https://accounts.example.com",
        "my-service",
        jwks.clone(),
    )])
    .with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    assert!(
        matches!(
            validate_bearer_token(Some(&header), &pinned),
            Err(BearerError::Jwt(_))
        ),
        "a token for another audience is refused by default"
    );

    let any = BearerConfig::new(vec![BearerIssuerConfig::any_audience_dangerous(
        "https://accounts.example.com",
        jwks,
    )])
    .with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    let identity = validate_bearer_token(Some(&header), &any)
        .expect("validates")
        .expect("a bearer token is present");
    assert_eq!(identity.audiences, vec!["some-other-service"]);
}

// ── the token's type ─────────────────────────────────────────────────

/// A token signed with `typ` in its header, or with none.
fn sign_typed(private_der: &[u8], kid: &str, typ: Option<&str>) -> String {
    use crate::jwt::encode;
    use jsonwebtoken::{EncodingKey, Header};
    let key = EncodingKey::from_rsa_der(private_der);
    let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(kid.to_string());
    header.typ = typ.map(str::to_string);
    encode(&header, &valid_claims(), &key).expect("JWT encode")
}

/// An issuer that names a `typ` accepts a token of that type, under the
/// media-type spelling too, and refuses one of another type or of none.
#[test]
fn an_issuer_that_names_a_typ_refuses_a_token_of_another_type() {
    let (der, jwks, kid) = rsa_keypair();
    let config = BearerConfig::new(vec![
        BearerIssuerConfig::new("https://accounts.example.com", "my-service", Arc::new(jwks))
            .with_typ("at+jwt"),
    ])
    .with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at_reference(),
    ));
    for typ in [Some("at+jwt"), Some("application/at+jwt")] {
        let header = format!("Bearer {}", sign_typed(&der, &kid, typ));
        assert!(
            matches!(validate_bearer_token(Some(&header), &config), Ok(Some(_))),
            "{typ:?} is accepted"
        );
    }
    for typ in [Some("JWT"), None] {
        let header = format!("Bearer {}", sign_typed(&der, &kid, typ));
        assert!(
            matches!(
                validate_bearer_token(Some(&header), &config),
                Err(BearerError::Jwt(_))
            ),
            "{typ:?} is refused"
        );
    }
}

/// An issuer that names no `typ` does not read it: a workload token carries
/// `JWT` or no `typ`, and both are accepted.
#[test]
fn an_issuer_that_names_no_typ_accepts_a_token_of_any_type() {
    let (der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    assert_eq!(config.issuers()[0].expected_typ(), None);
    for typ in [Some("JWT"), None, Some("at+jwt")] {
        let header = format!("Bearer {}", sign_typed(&der, &kid, typ));
        assert!(
            matches!(validate_bearer_token(Some(&header), &config), Ok(Some(_))),
            "{typ:?} is accepted"
        );
    }
}

/// The access-token `typ` is assigned to the issuers marked as issuing
/// access tokens, over any `typ` they named, and to no other.
#[test]
fn the_access_token_typ_is_assigned_only_to_issuers_of_access_tokens() {
    let jwks = Arc::new(JwkSet { keys: Vec::new() });
    let config = BearerConfig::new(vec![
        BearerIssuerConfig::new("https://idp.example.com", "api", jwks.clone())
            .with_typ("JWT")
            .issues_access_tokens(),
        BearerIssuerConfig::new("https://workloads.example.com", "api", jwks),
    ])
    .with_access_token_typ("at+jwt");
    let issuers = config.issuers();
    assert!(issuers[0].is_access_token_issuer());
    assert_eq!(issuers[0].expected_typ(), Some("at+jwt"));
    assert!(!issuers[1].is_access_token_issuer());
    assert_eq!(issuers[1].expected_typ(), None);
}

// ── the issuer list ──────────────────────────────────────────────────

/// Issuers added after construction join the list in order, and each reads
/// back its audience.
#[test]
fn issuers_added_after_construction_read_back_in_order() {
    let jwks = Arc::new(JwkSet { keys: Vec::new() });
    let mut config = BearerConfig::new(vec![BearerIssuerConfig::new(
        "https://a.example.com",
        "api",
        jwks.clone(),
    )])
    .with_issuer(BearerIssuerConfig::any_audience_dangerous(
        "https://b.example.com",
        jwks.clone(),
    ));
    config.push_issuer(BearerIssuerConfig::new(
        "https://c.example.com",
        "jobs",
        jwks,
    ));
    let read: Vec<(&str, Option<&str>)> = config
        .issuers()
        .iter()
        .map(|issuer| (issuer.issuer.as_str(), issuer.audience().exact()))
        .collect();
    assert_eq!(
        read,
        [
            ("https://a.example.com", Some("api")),
            ("https://b.example.com", None),
            ("https://c.example.com", Some("jobs")),
        ]
    );
    assert_eq!(config.issuers()[1].audience(), &Audience::AnyDangerous);
}

/// An issuer is removed in place and the others keep their order; one
/// changed and added back as an access-token issuer is assigned the
/// access-token `typ` the configuration was given.
#[test]
fn an_issuer_removed_and_one_changed_keep_the_rest_of_the_configuration() {
    let jwks = Arc::new(JwkSet { keys: Vec::new() });
    let trusted = |issuer: &str| BearerIssuerConfig::new(issuer, "api", jwks.clone());
    let mut config = BearerConfig::new(vec![
        trusted("https://a.example.com").issues_access_tokens(),
        trusted("https://b.example.com"),
        trusted("https://c.example.com"),
    ])
    .with_access_token_typ("at+jwt");
    let changed = config.issuers()[0].clone().with_extra_claims(["scope"]);
    config.retain_issuers(|issuer| {
        !["https://a.example.com", "https://b.example.com"].contains(&issuer.issuer.as_str())
    });
    config.push_issuer(changed);
    let read: Vec<(&str, Option<&str>)> = config
        .issuers()
        .iter()
        .map(|issuer| (issuer.issuer.as_str(), issuer.expected_typ()))
        .collect();
    assert_eq!(
        read,
        [
            ("https://c.example.com", None),
            ("https://a.example.com", Some("at+jwt")),
        ]
    );
    assert_eq!(config.issuers()[1].extra_claims, ["scope"]);
}

// ── several configs for one issuer ───────────────────────────────────

/// Two configs may name the same issuer (an old and a new key set, or one
/// per audience). A token the first one cannot verify is tried against the
/// next.
#[test]
fn a_token_is_tried_against_every_config_for_its_issuer() {
    let (_, other_jwks, _) = rsa_keypair();
    let (der, jwks, kid) = rsa_keypair();
    let issuer = |jwks: JwkSet| {
        BearerIssuerConfig::new("https://accounts.example.com", "my-service", Arc::new(jwks))
    };
    // The key that signed the token is the second config's.
    let config = BearerConfig::new(vec![issuer(other_jwks), issuer(jwks)]).with_clock(
        std::sync::Arc::new(axess_clock::testing::MockClock::at_reference()),
    );
    let token = sign_jwt(&der, &kid, &valid_claims());
    let identity = validate_bearer_token(Some(&format!("Bearer {token}")), &config)
        .expect("the second config verifies it")
        .expect("an identity");
    assert_eq!(identity.issuer, "https://accounts.example.com");
}

/// When no config for the issuer verifies the token, it is refused.
#[test]
fn a_token_no_config_for_its_issuer_verifies_is_refused() {
    let (_, jwks_a, _) = rsa_keypair();
    let (_, jwks_b, _) = rsa_keypair();
    let (der, _, kid) = rsa_keypair();
    let issuer = |jwks: JwkSet| {
        BearerIssuerConfig::new("https://accounts.example.com", "my-service", Arc::new(jwks))
    };
    let config = BearerConfig::new(vec![issuer(jwks_a), issuer(jwks_b)]).with_clock(
        std::sync::Arc::new(axess_clock::testing::MockClock::at_reference()),
    );
    let token = sign_jwt(&der, &kid, &valid_claims());
    assert!(matches!(
        validate_bearer_token(Some(&format!("Bearer {token}")), &config),
        Err(BearerError::Jwt(_))
    ));
}

// ── the Authorization header ─────────────────────────────────────────

/// The check's status for a request whose `Authorization` header is
/// `value`, and whether it found a workload.
async fn through_check_raw(
    value: axum::http::HeaderValue,
    config: BearerConfig,
) -> (axum::http::StatusCode, bool) {
    let (response, found) = checked(value, config);
    (response.status(), found)
}

/// A header that is not valid text carries a credential nobody can read,
/// so it is refused; passing the request on unauthenticated would let a
/// mangled token read as no token.
#[tokio::test]
async fn an_authorization_header_that_is_not_text_is_refused() {
    let (_, jwks, _) = rsa_keypair();
    let value = axum::http::HeaderValue::from_bytes(b"Bearer \xff\xfe").unwrap();
    let (status, _) = through_check_raw(value, make_config(jwks)).await;
    assert_eq!(status, axum::http::StatusCode::UNAUTHORIZED);
}

/// RFC 7235 section 2.1: the scheme is case-insensitive, and RFC 7230
/// allows more than one space after it.
#[tokio::test]
async fn the_bearer_scheme_is_case_insensitive_and_spaces_are_trimmed() {
    let (der, jwks, kid) = rsa_keypair();
    let token = sign_jwt(&der, &kid, &valid_claims());
    for header in [
        format!("bearer {token}"),
        format!("BEARER {token}"),
        format!("Bearer   {token}"),
        format!("Bearer {token} "),
    ] {
        let value = axum::http::HeaderValue::from_str(&header).unwrap();
        let (status, has) = through_check_raw(value, make_config(jwks.clone())).await;
        assert_eq!(status, axum::http::StatusCode::OK, "{header}");
        assert!(has, "{header} reads as the token it carries");
    }
}

/// The issuer of a token nobody has verified is the attacker's text: the
/// error carries a bounded, escaped copy, not the whole of it.
#[test]
fn an_untrusted_issuer_is_echoed_bounded_and_escaped() {
    let (private_der, jwks, kid) = rsa_keypair();
    let config = make_config(jwks);
    let mut claims = valid_claims();
    // Far past the echo cap, and inside the token size limit so the issuer
    // check, not the size check, is what refuses it.
    let forged = format!(
        "evil\nWARN forged line\r\u{1b}[31m\u{2028}{}",
        "x".repeat(4 * 1024)
    );
    claims["iss"] = serde_json::json!(forged);
    let token = sign_jwt(&private_der, &kid, &claims);

    let header = format!("Bearer {token}");
    let err = validate_bearer_token(Some(&header), &config).unwrap_err();

    let text = err.to_string();
    assert!(matches!(err, BearerError::UntrustedIssuer(_)), "{text}");
    assert!(
        text.len() <= "untrusted issuer: ".len() + MAX_ISSUER_ECHO_BYTES,
        "the error carries {} bytes",
        text.len()
    );
    assert!(
        !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "{text:?}"
    );
    assert!(text.ends_with("..."), "the cut is marked: {text}");
}

#[test]
fn a_short_issuer_is_echoed_whole_and_a_cut_keeps_characters_whole() {
    assert_eq!(
        echo_issuer("https://evil.example.com"),
        "https://evil.example.com"
    );
    let multibyte = "é".repeat(MAX_ISSUER_ECHO_BYTES);
    let echoed = echo_issuer(&multibyte);
    assert!(echoed.ends_with("..."));
    assert!(echoed.trim_end_matches("...").chars().all(|c| c == 'é'));

    // A cut that would fall inside a character moves back to the character's
    // start, never forward past the bound, and the mark of the cut is inside
    // the bound.
    let straddling = format!("a{}", "é".repeat(MAX_ISSUER_ECHO_BYTES));
    let echoed = echo_issuer(&straddling);
    assert_eq!(
        echoed,
        format!("a{}...", "é".repeat((MAX_ISSUER_ECHO_BYTES - 4) / 2))
    );
    assert!(echoed.len() <= MAX_ISSUER_ECHO_BYTES);
}

// ── The issuer's JWS policy ──────────────────────────────────────────

/// An issuer with no policy of its own verifies under the default JWS
/// policy, which holds RSA-PSS: a `PS256` token verifies.
#[test]
fn the_default_policy_verifies_ps256() {
    let (private_der, jwks, kid) = rsa_keypair_for(2048, "PS256");
    let token = sign_jwt_under(
        jsonwebtoken::Algorithm::PS256,
        &private_der,
        &kid,
        &valid_claims(),
    );
    let header = format!("Bearer {token}");
    let workload = validate_bearer_token(Some(&header), &make_config(jwks))
        .expect("PS256 is in the default policy")
        .expect("a bearer token is present");
    assert_eq!(
        workload.subject(),
        "spiffe://cluster.local/ns/default/sa/worker"
    );
}

/// An `RS256` token over the sample claims, signed by a 1024-bit key with
/// the `rsa` crate itself, since the aws-lc backend will not sign with a key
/// under 2048 bits; and a key set publishing the key.
fn rs256_token_of_a_1024_bit_key() -> (String, JwkSet) {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use rsa::sha2::{Digest as _, Sha256};
    use rsa::traits::PublicKeyParts;
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).expect("key generation");
    let public = key.to_public_key();
    let jwks = serde_json::from_value(serde_json::json!({
        "keys": [{
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": "weak-key",
            "n": URL_SAFE_NO_PAD.encode(public.n_bytes()),
            "e": URL_SAFE_NO_PAD.encode(public.e_bytes()),
        }]
    }))
    .expect("JwkSet parse");
    let header = serde_json::json!({"alg": "RS256", "kid": "weak-key", "typ": "JWT"});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(valid_claims().to_string())
    );
    let signature = key
        .sign(
            rsa::Pkcs1v15Sign::new::<Sha256>(),
            &Sha256::digest(input.as_bytes()),
        )
        .expect("PKCS#1 v1.5 signature");
    (
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)),
        jwks,
    )
}

/// An issuer with no policy of its own refuses a token whose key is a
/// 1024-bit RSA key, though the token's own signature holds: the default
/// policy's floor is 2048 bits.
#[test]
fn a_bearer_issuer_refuses_a_1024_bit_rsa_key() {
    let (token, jwks) = rs256_token_of_a_1024_bit_key();
    let header = format!("Bearer {token}");
    let result = validate_bearer_token(Some(&header), &make_config(jwks));
    match result {
        Err(BearerError::Jwt(e)) => {
            assert!(e.to_string().contains("1024 bits"), "{e}");
        }
        other => panic!("expected the weak key to be refused, got {other:?}"),
    }
}

/// A bearer issuer narrowed to the CNSA transition policy refuses an
/// `ES256` token by its algorithm and an `RS384` token whose key has 2048
/// bits by its key; the same `RS384` token verifies at an issuer with the
/// default policy, so the floor alone refuses it. The policy reads back as
/// it was set, and as the default when none was.
#[test]
fn cnsa_transition_refuses_es256_and_a_2048_bit_rs384_key() {
    use crate::jwt::policy::JwsPolicy;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let (private_der, jwks, kid) = rsa_keypair_for(2048, "RS384");
    let jwks = Arc::new(jwks);
    let issuer =
        || BearerIssuerConfig::new("https://accounts.example.com", "my-service", jwks.clone());
    let clock = Arc::new(axess_clock::testing::MockClock::at_reference());
    let cnsa = BearerConfig::new(vec![issuer().with_policy(JwsPolicy::cnsa_transition())])
        .with_clock(clock.clone());
    let default = BearerConfig::new(vec![issuer()]).with_clock(clock);

    let rs384 = sign_jwt_under(
        jsonwebtoken::Algorithm::RS384,
        &private_der,
        &kid,
        &valid_claims(),
    );
    let rs384 = format!("Bearer {rs384}");
    match validate_bearer_token(Some(&rs384), &cnsa) {
        Err(BearerError::Jwt(e)) => {
            assert!(e.to_string().contains("2048 bits"), "{e}");
            assert!(e.to_string().contains("3072-bit"), "{e}");
        }
        other => panic!("expected the 2048-bit key to be refused, got {other:?}"),
    }
    validate_bearer_token(Some(&rs384), &default)
        .expect("2048 bits meet the default floor")
        .expect("a bearer token is present");

    let es256 = format!(
        "Bearer {}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::json!({"alg": "ES256", "kid": kid}).to_string()),
        URL_SAFE_NO_PAD.encode(valid_claims().to_string()),
        URL_SAFE_NO_PAD.encode([0u8; 64])
    );
    match validate_bearer_token(Some(&es256), &cnsa) {
        Err(BearerError::Jwt(e)) => assert!(e.to_string().contains("ES256"), "{e}"),
        other => panic!("expected ES256 to be refused, got {other:?}"),
    }

    assert_eq!(
        issuer().with_policy(JwsPolicy::cnsa_transition()).policy(),
        &JwsPolicy::cnsa_transition()
    );
    assert_eq!(issuer().policy(), &JwsPolicy::default());
}

/// Every way to add an issuer without an audience pin is named in the log
/// with the issuer, and a pinned one is not.
#[test]
fn an_issuer_without_an_audience_pin_is_named_in_the_log() {
    let keys = || Arc::new(JwkSet { keys: vec![] });
    let pinned = BearerIssuerConfig::new("https://pinned.example.com", "my-service", keys());
    let any = |issuer: &str| BearerIssuerConfig::any_audience_dangerous(issuer, keys());

    let log = axess_testing::mock_tracing::TracingCapture::install();
    let config = BearerConfig::new(vec![pinned.clone()]);
    assert!(log.events().is_empty(), "a pinned issuer is not warned of");

    let config = config.with_issuer(any("https://added.example.com"));
    let constructed = BearerConfig::new(vec![pinned, any("https://first.example.com")]);
    let warned: Vec<String> = log.events().into_iter().map(|e| e.message).collect();
    assert_eq!(warned.len(), 2, "{warned:?}");
    for (line, issuer) in warned.iter().zip(["added", "first"]) {
        assert!(line.contains("no audience pin"), "{line}");
        assert!(
            line.contains(&format!("https://{issuer}.example.com")),
            "{line}"
        );
    }

    // What the log names, the configuration's own rendering shows too.
    for (config, issuer) in [(config, "added"), (constructed, "first")] {
        let rendered = format!("{config:?}");
        assert!(rendered.starts_with("BearerConfig"), "{rendered}");
        assert!(
            rendered.contains(issuer) && rendered.contains("pinned"),
            "{rendered}"
        );
    }
}

/// A request without a token is challenged for one and told of no error.
#[test]
fn a_missing_token_is_challenged_without_an_error() {
    use axum::response::IntoResponse as _;
    let answer = MissingBearerToken.into_response();
    assert_eq!(answer.status(), axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(
        answer.headers()[axum::http::header::WWW_AUTHENTICATE],
        "Bearer"
    );
}
