#![cfg(feature = "oauth")]
//! The requests a provider that binds tokens to a DPoP key sends (RFC 9449):
//! none without a key, each with a proof for its own method, URL and token,
//! and one more, with the server's nonce, only when the server asks for it.

use axess_clock::Clock as _;
use axess_clock::testing::MockClock;
use axess_factors::client_assertion::ClientAssertionSigner;
use axess_factors::egress::EgressPolicy;
use axess_factors::oauth::{
    DpopAlgorithm, DpopAlgorithms, DpopKey, DpopSigner, DpopVerifyRequest, FapiConfig,
    MemoryJtiCache, OAuthError, OAuthProvider, OAuthProviderConfig, verify_dpop_proof,
};
use axess_rng::testing::MockRng;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const NONCE: &str = "server-nonce-1";

/// What a provider under test is built as.
enum Client {
    /// With a secret, binding tokens to a DPoP key.
    Secret,
    /// With a secret, binding nothing.
    Unbound,
    /// Under the FAPI profile, with a signer.
    Fapi,
}

/// A loopback identity provider whose token, revocation and userinfo
/// endpoints answer by `answer`.
async fn idp(answer: impl Fn(&Request) -> ResponseTemplate + Send + Sync + 'static) -> MockServer {
    let server = MockServer::start().await;
    let mut document = axess_testing::oauth_wiremock::oauth_discovery_document(&server.uri());
    document["id_token_signing_alg_values_supported"] = json!(["PS256"]);
    document["dpop_signing_alg_values_supported"] = json!(["ES256", "ES384"]);
    document["userinfo_endpoint"] = json!(format!("{}/userinfo", server.uri()));
    for (at, body) in [
        ("/.well-known/openid-configuration", document),
        ("/jwks", json!({ "keys": [] })),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    Mock::given(wiremock::matchers::any())
        .respond_with(answer)
        .mount(&server)
        .await;
    server
}

async fn provider(server: &MockServer, clock: &MockClock, client: Client) -> OAuthProviderConfig {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
    let builder = OAuthProviderConfig::discover_screened(
        "idp",
        &server.uri(),
        "client-1",
        "secret",
        "https://rp.example/callback",
        EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("discovery")
    .with_clock(Arc::new(clock.clone()))
    .with_rng(Arc::new(MockRng::new(3)))
    .with_revocation_endpoint(format!("{}/revoke", server.uri()));
    match client {
        Client::Secret => builder.with_dpop(),
        Client::Unbound => builder.without_dpop(),
        Client::Fapi => {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let signer = ClientAssertionSigner::from_pem(
                "client-1",
                &key.serialize_pem(),
                jsonwebtoken::Algorithm::ES256,
            )
            .expect("a signer");
            builder
                .with_private_key_jwt(signer)
                .with_par_endpoint(format!("{}/par", server.uri()))
                .with_fapi(FapiConfig::default())
        }
    }
    .build()
    .expect("build")
}

/// The requests `server` received at `at`.
async fn received(server: &MockServer, at: &str) -> Vec<Request> {
    let mut requests = server.received_requests().await.expect("recorded");
    requests.retain(|request| request.url.path() == at);
    requests
}

fn header<'r>(request: &'r Request, name: &str) -> Option<&'r str> {
    request.headers.get(name).map(|v| v.to_str().expect("text"))
}

/// The claims of the proof `request` carries, once it verifies for the
/// request's own method and for `url`, for `token`, under `key`.
fn proof(
    request: &Request,
    url: &str,
    clock: &MockClock,
    token: Option<&str>,
    key: &DpopKey,
) -> Value {
    let jwt = header(request, "dpop").expect("a proof");
    let verified = verify_dpop_proof(
        DpopVerifyRequest {
            proof_jwt: jwt,
            htm: request.method.as_str(),
            htu: url,
            access_token: token,
            max_iat_skew: Duration::ZERO,
            jti_cache: &MemoryJtiCache::new().with_clock(Arc::new(clock.clone())),
            algorithms: DpopAlgorithms::default(),
        },
        clock.now(),
    )
    .expect("the proof verifies");
    assert_eq!(verified.thumbprint, key.thumbprint().unwrap());
    let payload = jwt.split('.').nth(1).expect("a payload");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn form(request: &Request) -> Vec<(String, String)> {
    url::form_urlencoded::parse(&request.body)
        .into_owned()
        .collect()
}

fn member<'f>(form: &'f [(String, String)], name: &str) -> Option<&'f str> {
    form.iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// A provider that binds tokens sends nothing without a key: the token it
/// would get, or show, would be a bearer token.
#[tokio::test]
async fn a_binding_provider_sends_no_request_without_a_key() {
    let clock = MockClock::at_reference();
    let server = idp(|_| ResponseTemplate::new(500)).await;
    let provider = provider(&server, &clock, Client::Secret).await;
    for refused in [
        provider.client_credentials(&[], None).await.err(),
        provider
            .refresh_token_unchecked("r-1", None, None)
            .await
            .err(),
        provider.fetch_userinfo_unchecked("a-1", None).await.err(),
    ] {
        assert!(
            matches!(refused, Some(OAuthError::DpopKeyRequired)),
            "{refused:?}"
        );
    }
    for endpoint in ["/token", "/userinfo"] {
        assert!(received(&server, endpoint).await.is_empty(), "{endpoint}");
    }
}

/// The token endpoint's nonce is echoed in one more request. The proof is a
/// new one, and so is the client's assertion, which a server takes once.
#[tokio::test]
async fn a_token_request_is_repeated_once_with_the_nonce_and_a_new_assertion() {
    let clock = MockClock::at_reference();
    let asked = std::sync::atomic::AtomicBool::new(false);
    let server = idp(move |_| {
        if asked.swap(true, std::sync::atomic::Ordering::SeqCst) {
            ResponseTemplate::new(200).set_body_json(
                json!({ "access_token": "a-1", "token_type": "DPoP", "expires_in": 60 }),
            )
        } else {
            ResponseTemplate::new(400)
                .insert_header("DPoP-Nonce", NONCE)
                .set_body_json(json!({ "error": "use_dpop_nonce" }))
        }
    })
    .await;
    let provider = provider(&server, &clock, Client::Fapi).await;
    let (key, rng) = (DpopKey::generate(&MockRng::new(11)), MockRng::new(1));
    let signer = DpopSigner {
        key: &key,
        rng: &rng,
    };

    let token = provider
        .client_credentials(&["reports", "audit"], Some(signer))
        .await
        .expect("a token");

    assert_eq!(&*token.access_token, "a-1");
    let requests = received(&server, "/token").await;
    assert_eq!(requests.len(), 2);
    let proofs: Vec<Value> = requests
        .iter()
        .map(|r| proof(r, &format!("{}/token", server.uri()), &clock, None, &key))
        .collect();
    assert_eq!(proofs[0].get("nonce"), None);
    assert_eq!(proofs[1]["nonce"], NONCE);
    assert_ne!(proofs[0]["jti"], proofs[1]["jti"]);
    let forms: Vec<_> = requests.iter().map(form).collect();
    for form in &forms {
        assert_eq!(member(form, "grant_type"), Some("client_credentials"));
        assert_eq!(member(form, "scope"), Some("reports audit"));
    }
    let assertion = |i: usize| member(&forms[i], "client_assertion").expect("an assertion");
    assert_ne!(assertion(0), assertion(1));
}

/// A client without a scope to ask for sends none, and a refusal is the
/// server's code, or a failure to repeat when the server itself failed.
#[tokio::test]
async fn a_refused_token_request_says_what_the_server_said() {
    let clock = MockClock::at_reference();
    let server = idp(|request| match member(&form(request), "refresh_token") {
        Some("down") => ResponseTemplate::new(503),
        _ => ResponseTemplate::new(400).set_body_json(json!({ "error": "invalid_grant" })),
    })
    .await;
    let provider = provider(&server, &clock, Client::Unbound).await;

    let refused = provider.client_credentials(&[], None).await.err();
    assert!(
        matches!(&refused, Some(OAuthError::TokenExchange(code)) if code == "invalid_grant"),
        "{refused:?}"
    );
    assert_eq!(
        member(&form(&received(&server, "/token").await[0]), "scope"),
        None
    );

    let refused = provider
        .refresh_token_unchecked("gone", None, None)
        .await
        .err();
    assert!(
        matches!(&refused, Some(OAuthError::TokenExchange(text)) if text.contains("invalid_grant")),
        "{refused:?}"
    );
    let failed = provider
        .refresh_token_unchecked("down", None, None)
        .await
        .err();
    assert!(
        matches!(
            failed,
            Some(OAuthError::TokenEndpointTransient { status: Some(503) })
        ),
        "{failed:?}"
    );
}

/// The userinfo endpoint is shown the token with a proof that names it. A
/// `401` that asks for a nonce is answered once with it; a nonce on any
/// other answer is no such question, so the answer stands as it is.
#[tokio::test]
async fn a_userinfo_request_is_repeated_only_when_the_server_asks() {
    let clock = MockClock::at_reference();
    let server = idp(|request| {
        let answer = |status: u16| {
            ResponseTemplate::new(status)
                .insert_header("DPoP-Nonce", NONCE)
                .set_body_json(json!({ "sub": "user-1" }))
        };
        let asks = r#"Bearer realm="api", DPoP error="use_dpop_nonce", algs="ES256""#;
        let token = header(request, "authorization")
            .unwrap_or_default()
            .to_string();
        let proof = header(request, "dpop").unwrap_or_default();
        let nonce = proof
            .split('.')
            .nth(1)
            .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
            .and_then(|payload| serde_json::from_slice::<Value>(&payload).ok())
            .is_some_and(|claims| claims["nonce"] == NONCE);
        match token.trim_start_matches("DPoP ") {
            "asks" if !nonce => answer(401).insert_header("WWW-Authenticate", asks),
            "expired" => answer(401).insert_header("WWW-Authenticate", "DPoP error=invalid_token"),
            "narrow" => answer(403).insert_header("WWW-Authenticate", asks),
            _ => answer(200),
        }
    })
    .await;
    let provider = provider(&server, &clock, Client::Secret).await;
    let (key, rng) = (DpopKey::generate(&MockRng::new(12)), MockRng::new(2));
    let signer = DpopSigner {
        key: &key,
        rng: &rng,
    };
    let mut seen = 0;
    for (token, sent, refusal) in [
        ("asks", 2, None),
        ("good", 1, None),
        (
            "expired",
            1,
            Some(OAuthError::AccessTokenExpired.to_string()),
        ),
        ("narrow", 1, Some(OAuthError::InsufficientScope.to_string())),
    ] {
        let answer = provider.fetch_userinfo_unchecked(token, Some(signer)).await;
        assert_eq!(answer.err().map(|e| e.to_string()), refusal, "{token}");
        let requests = received(&server, "/userinfo").await.split_off(seen);
        seen += requests.len();
        assert_eq!(requests.len(), sent, "{token}");
        for request in &requests {
            assert_eq!(
                header(request, "authorization"),
                Some(&*format!("DPoP {token}"))
            );
            proof(
                request,
                &format!("{}/userinfo", server.uri()),
                &clock,
                Some(token),
                &key,
            );
        }
    }
}

/// Under the FAPI profile a proof is signed `ES256`, whatever key a caller
/// holds; without the profile the key decides.
#[tokio::test]
async fn the_profile_refuses_a_key_of_another_curve_before_it_signs() {
    let clock = MockClock::at_reference();
    let server = idp(|_| ResponseTemplate::new(200).set_body_json(json!({ "sub": "u" }))).await;
    let rng = MockRng::new(4);
    let p384 = DpopKey::generate_for(DpopAlgorithm::Es384, &rng);
    let p256 = DpopKey::generate(&rng);
    for (client, key, taken) in [
        (Client::Fapi, &p256, true),
        (Client::Fapi, &p384, false),
        (Client::Secret, &p256, true),
        (Client::Secret, &p384, true),
    ] {
        let provider = provider(&server, &clock, client).await;
        let signer = DpopSigner { key, rng: &rng };
        let before = received(&server, "/userinfo").await.len();
        let answer = provider.fetch_userinfo_unchecked("a-1", Some(signer)).await;
        let sent = received(&server, "/userinfo").await.len() - before;
        assert_eq!(sent, usize::from(taken));
        match answer {
            Ok(_) => assert!(taken),
            Err(refused) => assert!(
                !taken && matches!(refused, OAuthError::DpopKeyAlgorithm { .. }),
                "{refused:?}"
            ),
        }
    }
}

/// A revocation names the token and what kind it is. That the server cannot
/// revoke that kind, that it failed and that it refused are three answers.
#[tokio::test]
async fn a_revocation_reads_the_servers_answer() {
    let clock = MockClock::at_reference();
    let server = idp(|request| {
        let refuse =
            |code: &str| ResponseTemplate::new(400).set_body_json(json!({ "error": code }));
        match member(&form(request), "token") {
            Some("held") => ResponseTemplate::new(200),
            Some("other-kind") => refuse("unsupported_token_type"),
            Some("down") => ResponseTemplate::new(503),
            _ => refuse("invalid_client"),
        }
    })
    .await;
    let provider = provider(&server, &clock, Client::Unbound).await;

    let revoke = |token: &'static str| provider.revoke_token(token, Some("refresh_token"), None);
    revoke("held").await.expect("revoked");
    assert!(matches!(
        revoke("other-kind").await,
        Err(OAuthError::UnsupportedTokenType)
    ));
    assert!(matches!(
        revoke("down").await,
        Err(OAuthError::TokenEndpointTransient { status: Some(503) })
    ));
    assert!(matches!(
        revoke("refused").await,
        Err(OAuthError::TokenExchange(_))
    ));

    let requests = received(&server, "/revoke").await;
    assert_eq!(requests.len(), 4);
    let form = form(&requests[0]);
    assert_eq!(member(&form, "token"), Some("held"));
    assert_eq!(member(&form, "token_type_hint"), Some("refresh_token"));
    assert_eq!(member(&form, "client_id"), Some("client-1"));
}
