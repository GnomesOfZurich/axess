//! The refresh-token exchange against a wiremock IdP that signs its tokens:
//! an ID token is optional (OIDC Core 12.2) and its nonce, when present, must
//! be the original one; a refreshed ID token's claims are read as a login
//! reads them, and it is held to the checks a login's is held to.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-rust-crypto --test oauth_refresh_outcome`

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_core::testing::oauth_provider::oauth_discover_provider;
use axess_factors::client_assertion::ClientAssertionSigner;
use axess_factors::oauth::{
    DpopKey, DpopSigner, FapiConfig, OAuthError, OAuthProvider, OAuthProviderConfig,
};
use axess_testing::oauth_wiremock::{
    oauth_discovery_document, oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::Digest as _;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

struct Idp {
    server: MockServer,
    der: Vec<u8>,
    kid: String,
    provider: OAuthProviderConfig,
}

async fn idp() -> Idp {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    let (der, jwk, kid) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let provider = oauth_discover_provider(&server.uri())
        .await
        .with_clock(std::sync::Arc::new(common::test_clock()))
        .build()
        .expect("build");
    Idp {
        server,
        der,
        kid,
        provider,
    }
}

impl Idp {
    fn id_token(&self, nonce: Option<&str>) -> String {
        match nonce {
            Some(n) => self.id_token_with(json!({ "nonce": n })),
            None => self.id_token_with(json!({})),
        }
    }

    /// The claims of an ID token for `alice`, with `extra` added.
    fn claims_with(&self, extra: Value) -> Value {
        let now = common::start().unix_seconds();
        let mut claims = json!({
            "iss": self.server.uri(),
            "sub": "alice",
            "aud": "test-client-id",
            "iat": now,
            "exp": now + 600,
        });
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        claims
    }

    /// An RS256 ID token for `alice`, carrying `extra` as well.
    fn id_token_with(&self, extra: Value) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        axess_factors::jwt::encode(
            &header,
            &self.claims_with(extra),
            &EncodingKey::from_rsa_der(&self.der),
        )
        .unwrap()
    }

    /// An RS256 ID token whose payload segment openidconnect decodes and
    /// whose signature verifies, but which a strict base64url reading
    /// refuses: the segment's last character carries trailing bits that are
    /// not zero.
    fn id_token_with_trailing_bits(&self) -> String {
        let header = json!({ "alg": "RS256", "typ": "JWT", "kid": self.kid });
        let header = B64.encode(serde_json::to_vec(&header).unwrap());
        // Pad the claims until the encoded payload leaves trailing bits in
        // its last character (a length that is not a multiple of four).
        let mut pad = String::new();
        let payload = loop {
            let encoded =
                B64.encode(serde_json::to_vec(&self.claims_with(json!({ "pad": pad }))).unwrap());
            if !encoded.len().is_multiple_of(4) {
                break encoded;
            }
            pad.push('x');
        };
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut bytes = payload.into_bytes();
        let last = bytes.last_mut().unwrap();
        let index = ALPHABET.iter().position(|c| c == last).unwrap();
        // The lowest bit of the last character is a trailing bit in either
        // case (two or four of them), so setting it changes no decoded byte.
        *last = ALPHABET[index | 1];
        let payload = String::from_utf8(bytes).unwrap();
        assert!(B64.decode(&payload).is_err(), "a strict reading refuses it");
        let signing_input = format!("{header}.{payload}");
        let signature = axess_factors::jwt::sign(
            signing_input.as_bytes(),
            &EncodingKey::from_rsa_der(&self.der),
            Algorithm::RS256,
        )
        .unwrap();
        format!("{signing_input}.{signature}")
    }

    async fn respond(&self, body: serde_json::Value) {
        self.server.reset().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&self.server)
            .await;
    }
}

/// A refresh response with no ID token is a success carrying the rotated
/// refresh token, not an error that drops it: the IdP has already spent the
/// token that was sent.
#[tokio::test]
async fn a_refresh_response_without_an_id_token_returns_the_rotated_tokens() {
    let idp = idp().await;
    idp.respond(json!({
        "access_token": "at2", "token_type": "Bearer", "expires_in": 600,
        "refresh_token": "rt2",
    }))
    .await;

    let outcome = idp
        .provider
        .refresh_token_unchecked("rt1", Some("n1"), None)
        .await
        .expect("no ID token is not a failure");
    assert!(outcome.id_token_claims.is_none());
    assert_eq!(&*outcome.refresh_token, "rt2");
    assert_eq!(&*outcome.access_token, "at2");
    assert_eq!(outcome.expires_in, Some(600));
}

/// Without a rotated token in the response the token that was sent stays.
#[tokio::test]
async fn the_sent_refresh_token_is_returned_when_the_idp_does_not_rotate() {
    let idp = idp().await;
    idp.respond(json!({ "access_token": "at2", "token_type": "Bearer", "expires_in": 60 }))
        .await;
    let outcome = idp
        .provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .unwrap();
    assert_eq!(&*outcome.refresh_token, "rt1");
}

/// OIDC Core 12.2: a nonce in a refresh ID token must equal the original; a
/// missing one is accepted.
#[tokio::test]
async fn the_refresh_id_token_nonce_must_be_the_original_when_present() {
    let idp = idp().await;
    let respond_with = |nonce: Option<&str>| {
        json!({
            "access_token": "at2", "token_type": "Bearer", "expires_in": 60,
            "refresh_token": "rt2", "id_token": idp.id_token(nonce),
        })
    };

    idp.respond(respond_with(Some("evil"))).await;
    let err = idp
        .provider
        .refresh_token_unchecked("rt1", Some("n1"), None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, OAuthError::IdTokenValidation(_)),
        "got {err:?}"
    );

    // A nonce with no original to compare it to is refused too.
    let err = idp
        .provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, OAuthError::IdTokenValidation(_)),
        "got {err:?}"
    );

    idp.respond(respond_with(Some("n1"))).await;
    let ok = idp
        .provider
        .refresh_token_unchecked("rt1", Some("n1"), None)
        .await
        .unwrap();
    assert_eq!(ok.id_token_claims.unwrap().subject, "alice");

    idp.respond(respond_with(None)).await;
    let ok = idp
        .provider
        .refresh_token_unchecked("rt1", Some("n1"), None)
        .await
        .unwrap();
    assert_eq!(ok.id_token_claims.unwrap().subject, "alice");
}

/// A refreshed ID token's `groups`, `roles` and `sid` are returned, read
/// from its verified payload as a login reads them.
#[tokio::test]
async fn a_refresh_returns_the_groups_roles_and_sid_of_the_refreshed_id_token() {
    let idp = idp().await;
    idp.respond(json!({
        "access_token": "at2", "token_type": "Bearer", "expires_in": 60,
        "refresh_token": "rt2",
        "id_token": idp.id_token_with(json!({
            "groups": ["a"], "roles": ["reader"], "sid": "session-1",
        })),
    }))
    .await;

    let claims = idp
        .provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .expect("refresh")
        .id_token_claims
        .expect("the refreshed ID token's claims");
    assert_eq!(claims.groups, ["a"]);
    assert_eq!(claims.roles, ["reader"]);
    assert_eq!(claims.oidc_sid.as_deref(), Some("session-1"));
    assert_eq!(claims.additional_claims["groups"], json!(["a"]));
}

/// The nonce of a refreshed ID token is returned with its claims.
#[tokio::test]
async fn the_nonce_of_a_refreshed_id_token_is_returned_with_its_claims() {
    let idp = idp().await;
    idp.respond(json!({
        "access_token": "at2", "token_type": "Bearer", "expires_in": 60,
        "refresh_token": "rt2", "id_token": idp.id_token(Some("n1")),
    }))
    .await;

    let claims = idp
        .provider
        .refresh_token_unchecked("rt1", Some("n1"), None)
        .await
        .expect("refresh")
        .id_token_claims
        .expect("claims");
    assert_eq!(claims.nonce.as_deref(), Some("n1"));
}

/// The refreshed claims carry the refresh token that was sent when the
/// response rotates none.
#[tokio::test]
async fn the_refreshed_claims_carry_the_sent_refresh_token_when_none_is_rotated() {
    let idp = idp().await;
    idp.respond(json!({
        "access_token": "at2", "token_type": "Bearer", "expires_in": 60,
        "id_token": idp.id_token(None),
    }))
    .await;

    let outcome = idp
        .provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .expect("refresh");
    assert_eq!(&*outcome.refresh_token, "rt1");
    let claims = outcome.id_token_claims.expect("claims");
    assert_eq!(claims.refresh_token.as_deref(), Some("rt1"));
    assert_eq!(claims.access_token.as_deref(), Some("at2"));
}

/// A refreshed ID token whose payload cannot be read strictly is refused, as
/// a login's is: its claims would otherwise be read from the typed view
/// alone.
#[tokio::test]
async fn a_refreshed_id_token_whose_payload_is_not_readable_is_refused() {
    let idp = idp().await;
    idp.respond(json!({
        "access_token": "at2", "token_type": "Bearer", "expires_in": 60,
        "refresh_token": "rt2", "id_token": idp.id_token_with_trailing_bits(),
    }))
    .await;

    let err = idp
        .provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .expect_err("an unreadable payload is refused");
    assert!(
        matches!(&err, OAuthError::IdTokenValidation(m) if m.contains("not readable")),
        "{err:?}"
    );
}

/// The OIDC `at_hash` of `access_token` under a SHA-256 algorithm.
fn at_hash(access_token: &str) -> String {
    let digest = sha2::Sha256::digest(access_token.as_bytes());
    B64.encode(&digest[..16])
}

/// A refreshed ID token whose `at_hash` is not the hash of the refreshed
/// access token is refused, as a login's is; one whose `at_hash` matches is
/// accepted.
#[tokio::test]
async fn a_refreshed_id_token_with_a_wrong_at_hash_is_refused() {
    let idp = idp().await;
    let respond_with = |hash: &str| {
        json!({
            "access_token": "at2", "token_type": "Bearer", "expires_in": 60,
            "refresh_token": "rt2",
            "id_token": idp.id_token_with(json!({ "at_hash": hash })),
        })
    };

    idp.respond(respond_with(&at_hash("another access token")))
        .await;
    let err = idp
        .provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .expect_err("a wrong at_hash is refused");
    assert!(
        matches!(&err, OAuthError::IdTokenValidation(m) if m.contains("at_hash")),
        "{err:?}"
    );

    idp.respond(respond_with(&at_hash("at2"))).await;
    idp.provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .expect("the hash of the refreshed access token is accepted");
}

/// A refreshed ID token whose `azp` names another client is refused, as a
/// login's is, though its `aud` names only this client; one whose `azp` is
/// this client is accepted.
#[tokio::test]
async fn a_refreshed_id_token_authorised_for_another_client_is_refused() {
    let idp = idp().await;
    let respond_with = |azp: &str| {
        json!({
            "access_token": "at2", "token_type": "Bearer", "expires_in": 60,
            "refresh_token": "rt2",
            "id_token": idp.id_token_with(json!({ "azp": azp })),
        })
    };

    idp.respond(respond_with("another-client")).await;
    let err = idp
        .provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .expect_err("an ID token authorised for another client is refused");
    assert!(
        matches!(&err, OAuthError::IdTokenValidation(m) if m.contains("azp")),
        "{err:?}"
    );

    idp.respond(respond_with("test-client-id")).await;
    idp.provider
        .refresh_token_unchecked("rt1", None, None)
        .await
        .expect("an ID token authorised for this client is accepted");
}

// ── Under the FAPI profile ───────────────────────────────────────────────────

/// An IdP for a FAPI provider: it signs with PS256, advertises a PAR
/// endpoint, and answers every token request with `token`.
struct FapiIdp {
    server: MockServer,
    der: Vec<u8>,
    kid: String,
}

impl FapiIdp {
    async fn start() -> Self {
        let server = MockServer::start().await;
        let issuer = server.uri();
        let (der, mut jwk, kid) = oauth_generate_rsa_keypair();
        jwk.as_object_mut().unwrap().remove("alg");
        let mut doc = oauth_discovery_document(&issuer);
        doc["id_token_signing_alg_values_supported"] = json!(["PS256"]);
        doc["pushed_authorization_request_endpoint"] = json!(format!("{issuer}/par"));
        Mock::given(method("GET"))
            .and(path("/.well-known/openid-configuration"))
            .respond_with(ResponseTemplate::new(200).set_body_json(doc))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "keys": [jwk] })))
            .mount(&server)
            .await;
        Self { server, der, kid }
    }

    /// A FAPI provider: `private_key_jwt`, DPoP-bound tokens, the default
    /// ID-token limits.
    async fn provider(&self) -> OAuthProviderConfig {
        axess_core::tls::install_default_provider().expect("the default provider is in force");
        let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let signer = ClientAssertionSigner::new(
            "test-client-id",
            EncodingKey::from_ec_der(&client_key.serialize_der()),
            Algorithm::ES256,
        )
        .expect("the key signs under its algorithm");
        oauth_discover_provider(&self.server.uri())
            .await
            .with_clock(std::sync::Arc::new(common::test_clock()))
            .with_private_key_jwt(signer)
            .with_fapi(FapiConfig::default())
            .build()
            .expect("a FAPI provider")
    }

    /// A PS256 ID token for `alice`, live for `lifetime` seconds and carrying
    /// `extra`.
    fn id_token(&self, lifetime: i64, extra: Value) -> String {
        let now = common::start().unix_seconds();
        let mut claims = json!({
            "iss": self.server.uri(),
            "sub": "alice",
            "aud": "test-client-id",
            "iat": now,
            "exp": now + lifetime,
        });
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let mut header = Header::new(Algorithm::PS256);
        header.kid = Some(self.kid.clone());
        axess_factors::jwt::encode(&header, &claims, &EncodingKey::from_rsa_der(&self.der)).unwrap()
    }

    async fn respond(&self, id_token: String) {
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "at2", "token_type": "DPoP", "expires_in": 60,
                "refresh_token": "rt2", "id_token": id_token,
            })))
            .mount(&self.server)
            .await;
    }
}

/// Refresh through a FAPI provider with a DPoP key.
async fn fapi_refresh(
    provider: &OAuthProviderConfig,
) -> Result<axess_factors::oauth::RefreshOutcome, OAuthError> {
    let rng = axess_rng::testing::MockRng::new(7);
    let key = DpopKey::generate(&rng);
    provider
        .refresh_token_unchecked(
            "rt1",
            None,
            Some(DpopSigner {
                key: &key,
                rng: &rng,
            }),
        )
        .await
}

/// Under the FAPI profile a refreshed ID token with a wrong `at_hash` is
/// refused.
#[tokio::test]
async fn under_fapi_a_refreshed_id_token_with_a_wrong_at_hash_is_refused() {
    let idp = FapiIdp::start().await;
    let provider = idp.provider().await;
    idp.respond(idp.id_token(120, json!({ "at_hash": at_hash("another access token") })))
        .await;

    let err = fapi_refresh(&provider)
        .await
        .expect_err("a wrong at_hash is refused");
    assert!(
        matches!(&err, OAuthError::IdTokenValidation(m) if m.contains("at_hash")),
        "{err:?}"
    );
}

/// Under the FAPI profile a refreshed ID token is held to the profile's
/// lifetime cap, as a login's is.
#[tokio::test]
async fn under_fapi_a_refreshed_id_token_past_the_lifetime_cap_is_refused() {
    let idp = FapiIdp::start().await;
    let provider = idp.provider().await;
    idp.respond(idp.id_token(600, json!({}))).await;

    let err = fapi_refresh(&provider)
        .await
        .expect_err("a lifetime past the cap is refused");
    assert!(
        matches!(&err, OAuthError::IdTokenValidation(m) if m.contains("FAPI cap")),
        "{err:?}"
    );
}

/// Under the FAPI profile a refreshed ID token within the profile's limits,
/// with the `at_hash` of the refreshed access token, is accepted.
#[tokio::test]
async fn under_fapi_a_refreshed_id_token_within_the_limits_is_accepted() {
    let idp = FapiIdp::start().await;
    let provider = idp.provider().await;
    idp.respond(idp.id_token(120, json!({ "at_hash": at_hash("at2") })))
        .await;

    let outcome = fapi_refresh(&provider).await.expect("refresh");
    assert_eq!(outcome.id_token_claims.expect("claims").subject, "alice");
}
