//! DPoP without the FAPI profile, against a wiremock IdP: a provider that
//! authenticates with a client secret binds its tokens to a DPoP key when the
//! IdP advertises DPoP, sends Bearer requests when it does not or when the
//! deployment opts out, and refreshes with the key the login returned, after
//! a restart too.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test oauth_dpop_wiremock`

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::ids::TenantId;
use axess_core::authn::service::OAuthCallbackRoute;
use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::federation::oauth_tenant::{
    MemoryTenantOAuthProviderStore, StoredTenantOAuthProviders, TenantClientCredential, TenantDpop,
    TenantOAuthProviderRecord, TenantOAuthProviders as _,
};
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use axess_factors::FactorSecret;
use axess_factors::client_assertion::ClientAssertionSigner;
use axess_factors::oauth::{
    DpopAlgorithm, DpopKey, FapiConfig, OAuthClaims, OAuthError, OAuthLoginOptions,
    OAuthProvider as _, OAuthProviderBuilder, OAuthProviderConfig, SenderConstraint,
};
use axess_testing::oauth_wiremock::{oauth_discovery_document, oauth_generate_rsa_keypair};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::Digest;
use std::sync::{Arc, Mutex};
use wiremock::{
    Mock, MockServer, Request, Respond, ResponseTemplate,
    matchers::{method, path},
};

const CLIENT_ID: &str = "test-client-id";
const SECRET: &str = "test-secret";

type Authn = RequestAuthnService<MockIdentityStore, MockFactorStore>;

// ── The IdP ──────────────────────────────────────────────────────────────────

/// What the IdP's endpoints saw, in arrival order.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    authorization: Option<String>,
    dpop: Option<String>,
    form: Vec<(String, String)>,
}

impl Seen {
    fn form(&self, key: &str) -> Option<&str> {
        self.form
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

type Answer = Box<dyn Fn(&Seen) -> ResponseTemplate + Send + Sync>;

/// An endpoint that records its requests and answers as scripted.
struct Recorder {
    seen: Arc<Mutex<Vec<Seen>>>,
    answer: Answer,
}

impl Respond for Recorder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let header = |name: &str| {
            request
                .headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let seen = Seen {
            path: request.url.path().to_string(),
            authorization: header("authorization"),
            dpop: header("dpop"),
            form: url::form_urlencoded::parse(&request.body)
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect(),
        };
        self.seen.lock().unwrap().push(seen.clone());
        (self.answer)(&seen)
    }
}

struct Idp {
    server: MockServer,
    issuer: String,
    private_der: Vec<u8>,
    kid: String,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Idp {
    /// An IdP signing ID tokens with `RS256`, with a PAR endpoint, whose
    /// discovery document carries `extra` on top of the usual members.
    async fn start(extra: Value) -> Self {
        let server = MockServer::start().await;
        let issuer = server.uri();
        let (private_der, jwk, kid) = oauth_generate_rsa_keypair();
        let mut doc = oauth_discovery_document(&issuer);
        doc["pushed_authorization_request_endpoint"] = json!(format!("{issuer}/par"));
        doc.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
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
        Self {
            server,
            issuer,
            private_der,
            kid,
            seen: Arc::default(),
        }
    }

    /// An IdP that advertises DPoP with the algorithm axess signs proofs
    /// with.
    async fn advertising_dpop() -> Self {
        Self::start(json!({ "dpop_signing_alg_values_supported": ["ES256", "PS256"] })).await
    }

    async fn mount(
        &self,
        verb: &str,
        at: &str,
        answer: impl Fn(&Seen) -> ResponseTemplate + Send + Sync + 'static,
    ) {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(Recorder {
                seen: self.seen.clone(),
                answer: Box::new(answer),
            })
            .mount(&self.server)
            .await;
    }

    fn requests_to(&self, at: &str) -> Vec<Seen> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.path == at)
            .cloned()
            .collect()
    }

    fn id_token(&self, nonce: &str) -> String {
        let now = common::start().unix_seconds();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        axess_factors::jwt::encode(
            &header,
            &json!({
                "iss": self.issuer,
                "sub": "alice-subject",
                "aud": CLIENT_ID,
                "exp": now + 120,
                "iat": now,
                "nonce": nonce,
            }),
            &EncodingKey::from_rsa_der(&self.private_der),
        )
        .expect("sign")
    }

    /// The builder of a provider discovered with a client secret.
    async fn builder(&self, clock: &MockClock) -> OAuthProviderBuilder {
        axess_core::tls::install_default_provider().expect("the default provider is in force");
        OAuthProviderConfig::discover_screened(
            "test",
            &self.issuer,
            CLIENT_ID,
            SECRET,
            "http://localhost:3000/callback",
            axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
        )
        .await
        .expect("discovery")
        .with_clock(std::sync::Arc::new(clock.clone()))
    }

    /// A provider discovered with a client secret and nothing else
    /// configured.
    async fn provider(&self, clock: &MockClock) -> OAuthProviderConfig {
        self.builder(clock).await.build().expect("build")
    }

    /// A token endpoint that answers every grant: with `token_type` `DPoP`
    /// and an access token whose `cnf.jkt` names the key of the request's
    /// proof (or `jkt` when given) when a proof came, and with `Bearer`
    /// when none did. The code exchange carries `id_token`.
    async fn mount_token(&self, id_token: Option<String>, jkt: Option<&'static str>) {
        self.mount("POST", "/token", move |seen| {
            let refresh = seen.form("grant_type") == Some("refresh_token");
            let n = if refresh { 2 } else { 1 };
            let mut body = match &seen.dpop {
                Some(proof) => {
                    let bound =
                        jkt.map_or_else(|| header_thumbprint(&segment(proof, 0)), str::to_string);
                    json!({ "access_token": access_jwt(n, &bound), "token_type": "DPoP" })
                }
                None => json!({ "access_token": format!("access-{n}"), "token_type": "Bearer" }),
            };
            body["expires_in"] = json!(300);
            body["refresh_token"] = json!(format!("rt{n}"));
            if let (false, Some(id)) = (refresh, &id_token) {
                body["id_token"] = json!(id);
            }
            ResponseTemplate::new(200).set_body_json(body)
        })
        .await;
    }

    async fn mount_userinfo(&self) {
        self.mount("GET", "/userinfo", |_| {
            ResponseTemplate::new(200).set_body_json(json!({ "sub": "alice-subject" }))
        })
        .await;
    }
}

/// An access token in JWT form whose `cnf.jkt` is `jkt`. The client reads
/// the claim without verifying the signature, which is the resource
/// server's to check.
fn access_jwt(n: usize, jkt: &str) -> String {
    let part = |v: Value| B64.encode(v.to_string());
    format!(
        "{}.{}.{}",
        part(json!({ "alg": "ES256", "typ": "at+jwt" })),
        part(json!({ "jti": format!("access-{n}"), "cnf": { "jkt": jkt } })),
        B64.encode("signature"),
    )
}

fn service(clock: &MockClock, provider: OAuthProviderConfig) -> Authn {
    AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_oauth_provider(provider)
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

/// Log in through `provider` against `idp`, whose token endpoint answers as
/// [`Idp::mount_token`] does with `jkt`.
async fn login(
    clock: &MockClock,
    idp: &Idp,
    provider: OAuthProviderConfig,
    jkt: Option<&'static str>,
) -> (Authn, Result<OAuthClaims, OAuthError>) {
    let authn = service(clock, provider);
    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .expect("begin");
    let get = |key: &'static str| {
        let session = &session;
        async move {
            session
                .get_custom(key)
                .await
                .and_then(|v| v.as_str().map(str::to_owned))
                .expect(key)
        }
    };
    let nonce = get("axess.oauth.nonce").await;
    let csrf = get("axess.oauth.csrf_state").await;
    idp.mount_token(Some(idp.id_token(&nonce)), jkt).await;
    let result = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "code",
            &csrf,
            None,
            &session,
        )
        .await;
    (authn, result)
}

// ── Reading a proof ──────────────────────────────────────────────────────────

fn segment(jwt: &str, index: usize) -> Value {
    let part = jwt.split('.').nth(index).expect("segment");
    serde_json::from_slice(&B64.decode(part).expect("base64")).expect("json")
}

/// The RFC 7638 thumbprint of the `jwk` member of a proof header.
fn header_thumbprint(header: &Value) -> String {
    let jwk = &header["jwk"];
    let canonical = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
        jwk["crv"].as_str().unwrap(),
        jwk["kty"].as_str().unwrap(),
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    B64.encode(sha2::Sha256::digest(canonical.as_bytes()))
}

/// `(header, payload)` of the proof `seen` carries.
fn proof_of(seen: &Seen) -> (Value, Value) {
    let proof = seen.dpop.as_deref().expect("a DPoP header");
    let header = segment(proof, 0);
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    (header, segment(proof, 1))
}

/// The client secret travelled, as a Basic header (openidconnect's default)
/// or in the form.
fn authenticated_by_secret(seen: &Seen) -> bool {
    let basic = B64.encode(format!("{CLIENT_ID}:{SECRET}"));
    let basic_padded =
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{SECRET}"));
    seen.form("client_secret") == Some(SECRET)
        || seen
            .authorization
            .as_deref()
            .is_some_and(|a| a == format!("Basic {basic}") || a == format!("Basic {basic_padded}"))
}

// ── The default follows the discovery document ───────────────────────────────

#[tokio::test]
async fn a_client_secret_provider_binds_tokens_when_the_idp_advertises_dpop() {
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let provider = idp.provider(&clock).await;
    assert!(provider.binds_to_dpop(), "on by default when advertised");

    let (authn, claims) = login(&clock, &idp, provider, None).await;
    let claims = claims.expect("login");

    let exchange = &idp.requests_to("/token")[0];
    assert!(
        authenticated_by_secret(exchange),
        "the client still authenticates with its secret: {exchange:?}"
    );
    let (header, payload) = proof_of(exchange);
    assert_eq!(payload["htm"], "POST");
    assert_eq!(payload["htu"], format!("{}/token", idp.issuer));
    let key = claims
        .dpop_key
        .clone()
        .expect("the login returns its DPoP key");
    assert_eq!(header_thumbprint(&header), key.thumbprint().unwrap());
    assert!(
        idp.requests_to("/par").is_empty(),
        "standalone DPoP does not switch PAR on"
    );

    idp.mount_userinfo().await;
    let access = String::from(&*claims.access_token.clone().expect("an access token"));
    authn
        .oauth_global()
        .fetch_userinfo("test", &access, "alice-subject", Some(&key))
        .await
        .expect("userinfo");
    let userinfo = &idp.requests_to("/userinfo")[0];
    assert_eq!(
        userinfo.authorization.as_deref(),
        Some(format!("DPoP {access}").as_str())
    );
    let (header, payload) = proof_of(userinfo);
    assert_eq!(header_thumbprint(&header), key.thumbprint().unwrap());
    assert_eq!(
        payload["ath"],
        B64.encode(sha2::Sha256::digest(access.as_bytes()))
    );

    let err = authn
        .oauth_global()
        .fetch_userinfo("test", &access, "alice-subject", None)
        .await
        .expect_err("a bound token is not sent as Bearer");
    assert!(matches!(err, OAuthError::DpopKeyRequired), "{err:?}");
    assert_eq!(
        idp.requests_to("/userinfo").len(),
        1,
        "nothing more was sent"
    );
}

#[tokio::test]
async fn an_access_token_bound_to_another_key_is_refused() {
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let provider = idp.provider(&clock).await;
    let (authn, result) = login(&clock, &idp, provider, Some("some-other-thumbprint")).await;
    assert!(
        matches!(result, Err(OAuthError::TokenExchange(_))),
        "cnf.jkt names another key: {result:?}"
    );
    assert!(
        idp.requests_to("/token")[0].dpop.is_some(),
        "a proof was sent"
    );
    drop(authn);
}

/// The size of the access token does not decide whether its binding is
/// read: one with hundreds of groups in it is held to its key too.
#[tokio::test]
async fn a_large_access_token_bound_to_another_key_is_refused() {
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let provider = idp.provider(&clock).await;
    let other_key: &'static str = format!("another-key-{}", "x".repeat(16 * 1024)).leak();
    let (authn, result) = login(&clock, &idp, provider, Some(other_key)).await;
    assert!(
        matches!(result, Err(OAuthError::TokenExchange(_))),
        "cnf.jkt names another key: {:?}",
        result.map(|_| ())
    );
    drop(authn);
}

#[tokio::test]
async fn an_idp_that_does_not_advertise_dpop_gets_bearer_requests() {
    let clock = common::test_clock();
    for extra in [
        json!({}),
        json!({ "dpop_signing_alg_values_supported": [] }),
        json!({ "dpop_signing_alg_values_supported": ["PS256", "EdDSA"] }),
    ] {
        let idp = Idp::start(extra.clone()).await;
        let provider = idp.provider(&clock).await;
        assert!(!provider.binds_to_dpop(), "off for {extra}");

        let (authn, claims) = login(&clock, &idp, provider, None).await;
        let claims = claims.expect("login");
        assert!(claims.dpop_key.is_none(), "{extra}");
        assert!(idp.requests_to("/token")[0].dpop.is_none(), "{extra}");

        idp.mount_userinfo().await;
        authn
            .oauth_global()
            .fetch_userinfo("test", "access-1", "alice-subject", None)
            .await
            .expect("userinfo");
        assert_eq!(
            idp.requests_to("/userinfo")[0].authorization.as_deref(),
            Some("Bearer access-1"),
            "{extra}"
        );
    }
}

// ── The explicit settings ────────────────────────────────────────────────────

#[tokio::test]
async fn without_dpop_sends_no_proof_and_takes_bearer() {
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let provider = idp
        .builder(&clock)
        .await
        .without_dpop()
        .build()
        .expect("without_dpop");
    assert!(!provider.binds_to_dpop());

    let (authn, claims) = login(&clock, &idp, provider, None).await;
    let claims = claims.expect("login");
    assert!(claims.dpop_key.is_none());
    assert!(idp.requests_to("/token")[0].dpop.is_none(), "no proof");

    let outcome = authn
        .oauth_global()
        .refresh_oauth_token("test", "rt1", "alice-subject", None, None)
        .await
        .expect("a bare refresh");
    assert_eq!(&*outcome.refresh_token, "rt2");
    assert!(idp.requests_to("/token")[1].dpop.is_none(), "no proof");

    idp.mount_userinfo().await;
    authn
        .oauth_global()
        .fetch_userinfo("test", "access-2", "alice-subject", None)
        .await
        .expect("userinfo");
    assert_eq!(
        idp.requests_to("/userinfo")[0].authorization.as_deref(),
        Some("Bearer access-2")
    );
}

#[tokio::test]
async fn with_dpop_requires_the_idp_to_advertise_it() {
    let clock = common::test_clock();
    let idp = Idp::start(json!({})).await;
    let err = idp
        .builder(&clock)
        .await
        .with_dpop()
        .build()
        .err()
        .expect("refused when the IdP does not advertise DPoP");
    assert!(matches!(err, OAuthError::Config(_)), "{err:?}");

    let idp = Idp::advertising_dpop().await;
    let provider = idp
        .builder(&clock)
        .await
        .without_dpop()
        .with_dpop()
        .build()
        .expect("with_dpop");
    assert!(provider.binds_to_dpop(), "the later setting wins");
}

// ── The algorithm the client signs with ──────────────────────────────────────

/// Log in through `provider` and check that the token request's proof and
/// the key the claims return are both on the curve of `algorithm`.
async fn assert_login_signs(
    clock: &MockClock,
    idp: &Idp,
    provider: OAuthProviderConfig,
    algorithm: DpopAlgorithm,
) {
    assert_eq!(provider.dpop_algorithm(), algorithm);
    let (authn, claims) = login(clock, idp, provider, None).await;
    let key = claims.expect("login").dpop_key.expect("a DPoP key");
    assert_eq!(key.algorithm(), algorithm);
    let exchange = &idp.requests_to("/token")[0];
    let header = segment(exchange.dpop.as_deref().expect("a DPoP header"), 0);
    assert_eq!(header["alg"], algorithm.name());
    assert_eq!(header["jwk"]["crv"], algorithm.curve().jwk_name());
    assert_eq!(header_thumbprint(&header), key.thumbprint().unwrap());
    drop(authn);
}

/// Outside the FAPI profile the client signs `ES384` wherever the IdP lists
/// it, whether beside `ES256` or alone, and `ES256` where it lists only
/// that.
#[tokio::test]
async fn the_client_signs_es384_when_the_server_advertises_it_outside_fapi() {
    let clock = common::test_clock();
    for (advertised, algorithm) in [
        (json!(["ES256", "ES384"]), DpopAlgorithm::Es384),
        (json!(["ES384"]), DpopAlgorithm::Es384),
        (json!(["ES256", "PS256"]), DpopAlgorithm::Es256),
    ] {
        let idp = Idp::start(json!({ "dpop_signing_alg_values_supported": advertised })).await;
        let provider = idp.provider(&clock).await;
        assert!(provider.binds_to_dpop(), "on by default for {advertised}");
        assert_login_signs(&clock, &idp, provider, algorithm).await;
    }
}

/// `with_dpop` takes an IdP that advertises `ES384` alone, and signs with
/// it.
#[tokio::test]
async fn with_dpop_accepts_an_idp_that_advertises_only_es384() {
    let clock = common::test_clock();
    let idp = Idp::start(json!({ "dpop_signing_alg_values_supported": ["ES384"] })).await;
    let provider = idp
        .builder(&clock)
        .await
        .with_dpop()
        .build()
        .expect("with_dpop");
    assert_login_signs(&clock, &idp, provider, DpopAlgorithm::Es384).await;
}

/// `with_dpop_algorithm` keeps `ES256`, for resource servers that verify
/// only that, where the IdP lists `ES384` as well; a pin the IdP does not
/// list is refused at build.
#[tokio::test]
async fn with_dpop_algorithm_keeps_es256_where_the_idp_also_lists_es384() {
    let clock = common::test_clock();
    let idp = Idp::start(json!({ "dpop_signing_alg_values_supported": ["ES384", "ES256"] })).await;
    let provider = idp
        .builder(&clock)
        .await
        .with_dpop_algorithm(DpopAlgorithm::Es256)
        .build()
        .expect("a pin the IdP lists");
    assert_login_signs(&clock, &idp, provider, DpopAlgorithm::Es256).await;

    let idp = Idp::start(json!({ "dpop_signing_alg_values_supported": ["ES384"] })).await;
    let err = idp
        .builder(&clock)
        .await
        .with_dpop_algorithm(DpopAlgorithm::Es256)
        .build()
        .err()
        .expect("a pin the IdP does not list");
    assert!(
        matches!(&err, OAuthError::Config(m) if m.contains("ES256")),
        "{err:?}"
    );
}

/// The FAPI profile binds tokens to a DPoP key through the same switch, and
/// `without_dpop` is refused under it whichever comes first.
#[tokio::test]
async fn the_fapi_profile_keeps_dpop_on_whatever_the_order() {
    let clock = common::test_clock();
    // The profile's ID tokens are signed `PS256`, `ES256` or `EdDSA`.
    let idp =
        Idp::start(json!({ "id_token_signing_alg_values_supported": ["RS256", "PS256"] })).await;
    let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let signer = || {
        ClientAssertionSigner::new(
            CLIENT_ID,
            EncodingKey::from_ec_der(&client_key.serialize_der()),
            Algorithm::ES256,
        )
        .expect("the key signs under its algorithm")
    };

    let fapi = idp
        .builder(&clock)
        .await
        .with_private_key_jwt(signer())
        .with_fapi(FapiConfig::default())
        .build()
        .expect("with_fapi");
    assert!(
        fapi.binds_to_dpop(),
        "FAPI with DPoP binds, advertised or not"
    );
    for without_first in [true, false] {
        let builder = idp.builder(&clock).await.with_private_key_jwt(signer());
        let builder = if without_first {
            builder.without_dpop().with_fapi(FapiConfig::default())
        } else {
            builder.with_fapi(FapiConfig::default()).without_dpop()
        };
        let err = builder
            .build()
            .err()
            .expect("FAPI's DPoP cannot be switched off");
        assert!(matches!(err, OAuthError::Config(_)), "{err:?}");
    }
}

/// Under the FAPI profile with mTLS the certificate binds the tokens: DPoP
/// is off even where the IdP advertises it, and `with_dpop` is refused
/// rather than adding a second binding the profile did not ask for, in
/// either order.
#[tokio::test]
async fn the_fapi_profile_with_mtls_turns_dpop_off() {
    let clock = common::test_clock();
    // DPoP advertised, and ID tokens signed `PS256` as the profile permits.
    let idp = Idp::start(json!({
        "dpop_signing_alg_values_supported": ["ES256", "PS256"],
        "id_token_signing_alg_values_supported": ["RS256", "PS256"],
    }))
    .await;
    // Removed on drop, whether or not the assertions below pass.
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client.example".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    std::fs::write(dir.join("client.pem"), cert.pem()).unwrap();
    std::fs::write(dir.join("client.key"), key.serialize_pem()).unwrap();
    let mtls = || FapiConfig {
        sender_constraint: SenderConstraint::Mtls {
            client_cert_path: dir.join("client.pem").to_string_lossy().into_owned(),
            client_key_path: dir.join("client.key").to_string_lossy().into_owned(),
        },
        ..Default::default()
    };

    assert!(
        idp.provider(&clock).await.binds_to_dpop(),
        "the IdP advertises DPoP"
    );
    let built = idp.builder(&clock).await.with_fapi(mtls()).build();
    let refused = [
        idp.builder(&clock)
            .await
            .with_dpop()
            .with_fapi(mtls())
            .build(),
        idp.builder(&clock)
            .await
            .with_fapi(mtls())
            .with_dpop()
            .build(),
    ];
    assert!(
        !built.expect("with_fapi").binds_to_dpop(),
        "the certificate binds the tokens"
    );
    for outcome in refused {
        let err = outcome.err().expect("no second binding under the profile");
        assert!(matches!(err, OAuthError::Config(_)), "{err:?}");
    }
}

// ── Refresh with the bound key ───────────────────────────────────────────────

/// The key is the adopter's to keep: stored with `DpopKey::to_bytes` beside
/// the refresh token, restored with `DpopKey::from_bytes` by another process
/// (a new provider and service here), and presented on the refresh. A login
/// against an IdP that lists `ES384` makes a P-384 key, which stores and
/// restores the same way. Without the key the refresh is refused before
/// anything is sent.
#[tokio::test]
async fn a_refresh_after_a_restart_presents_the_key_restored_from_its_stored_bytes() {
    for (advertised, algorithm) in [
        (json!(["ES256", "PS256"]), DpopAlgorithm::Es256),
        (json!(["ES384"]), DpopAlgorithm::Es384),
    ] {
        let idp = Idp::start(json!({ "dpop_signing_alg_values_supported": advertised })).await;
        refresh_after_a_restart(&idp, algorithm).await;
    }
}

/// The restart and refresh of
/// `a_refresh_after_a_restart_presents_the_key_restored_from_its_stored_bytes`
/// against `idp`, whose logins make a key for `algorithm`.
async fn refresh_after_a_restart(idp: &Idp, algorithm: DpopAlgorithm) {
    let clock = common::test_clock();
    let (first_process, claims) = login(&clock, idp, idp.provider(&clock).await, None).await;
    let claims = claims.expect("login");
    let key = claims.dpop_key.expect("key");
    assert_eq!(key.algorithm(), algorithm);
    let stored = key.to_bytes();
    let thumbprint = key.thumbprint().unwrap();

    // The first process ends before the restarted one begins.
    drop(first_process);
    let restarted = service(&clock, idp.provider(&clock).await);
    let err = restarted
        .oauth_global()
        .refresh_oauth_token("test", "rt1", "alice-subject", None, None)
        .await
        .expect_err("a bound refresh token is not refreshed bare");
    assert!(matches!(err, OAuthError::DpopKeyRequired), "{err:?}");
    assert_eq!(idp.requests_to("/token").len(), 1, "nothing was sent");

    let key = DpopKey::from_bytes(&stored).expect("reads back");
    let outcome = restarted
        .oauth_global()
        .refresh_oauth_token("test", "rt1", "alice-subject", None, Some(&key))
        .await
        .expect("refresh");
    assert_eq!(&*outcome.refresh_token, "rt2");
    let refresh = &idp.requests_to("/token")[1];
    assert_eq!(refresh.form("grant_type"), Some("refresh_token"));
    assert!(authenticated_by_secret(refresh));
    let proof = refresh.dpop.as_deref().expect("a DPoP header");
    let (header, payload) = (segment(proof, 0), segment(proof, 1));
    assert_eq!(header["alg"], algorithm.name());
    assert_eq!(header_thumbprint(&header), thumbprint);
    assert_eq!(payload["htm"], "POST");
    let access = segment(&outcome.access_token, 1);
    assert_eq!(
        access["cnf"]["jkt"], thumbprint,
        "the rotated token is bound to it"
    );
}

// ── Per-tenant providers ─────────────────────────────────────────────────────

fn tenant() -> TenantId {
    axess_core::authn::ids::testing::tenant("acme")
}

/// A tenant's provider against `idp`, authenticating with a client secret.
fn tenant_record(idp: &Idp, dpop: TenantDpop) -> TenantOAuthProviderRecord {
    TenantOAuthProviderRecord {
        tenant_id: tenant(),
        name: "test".into(),
        issuer: idp.issuer.clone(),
        client_id: CLIENT_ID.into(),
        redirect_url: "http://localhost:3000/callback".into(),
        scopes: vec![],
        credential: TenantClientCredential::Secret(FactorSecret::Plain(SECRET.into())),
        dpop,
        kind: None,
        id_tokens: Default::default(),
        dpop_algorithm: None,
        revision: 0,
    }
}

async fn tenant_directory(
    clock: &MockClock,
    record: TenantOAuthProviderRecord,
) -> Arc<StoredTenantOAuthProviders<MemoryTenantOAuthProviderStore>> {
    // The directory discovers its providers with an HTTP client, which needs
    // a process-wide rustls provider that no other test is relied on for.
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    let directory = Arc::new(
        StoredTenantOAuthProviders::new_unencrypted(
            MemoryTenantOAuthProviderStore::new(),
            axess_core::testing::oauth_tenant::ownership_assumed(),
        )
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_egress_policy(axess_factors::egress::EgressPolicy::screened_allowing_loopback_http()),
    );
    directory.upsert(record).await.expect("upsert");
    directory
}

/// A tenant whose resource servers take only Bearer tokens sets its record
/// to `Off`: the login against an IdP that advertises DPoP sends no proof
/// and returns no key.
#[tokio::test]
async fn a_tenant_record_set_to_off_sends_bearer_requests() {
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let directory = tenant_directory(&clock, tenant_record(&idp, TenantDpop::Off)).await;
    let provider = directory
        .provider(&tenant(), "test")
        .await
        .expect("built")
        .expect("a provider");
    assert!(!provider.binds_to_dpop(), "off whatever the IdP advertises");

    let authn: Authn = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_tenant_oauth_providers(directory.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    authn
        .begin_oauth_login_with_tenant_provider(
            "test",
            &OAuthLoginOptions::default(),
            &tenant(),
            &session,
        )
        .await
        .expect("begin");
    let nonce = session
        .get_custom("axess.oauth.nonce")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("nonce");
    let csrf = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("csrf");
    idp.mount_token(Some(idp.id_token(&nonce)), None).await;
    let claims = authn
        .finish_oauth_login(
            OAuthCallbackRoute::of_tenant(&tenant(), "test"),
            "code",
            &csrf,
            None,
            &session,
        )
        .await
        .expect("login");
    assert!(claims.dpop_key.is_none());
    let exchange = &idp.requests_to("/token")[0];
    assert!(exchange.dpop.is_none(), "no proof");
    assert!(authenticated_by_secret(exchange));
}

/// `Required` builds a bound provider against an IdP that advertises DPoP,
/// and refuses to build one against an IdP that does not.
#[tokio::test]
async fn a_tenant_record_that_requires_dpop_is_refused_where_the_idp_does_not_advertise_it() {
    let clock = common::test_clock();
    let silent = Idp::start(json!({})).await;
    let directory = tenant_directory(&clock, tenant_record(&silent, TenantDpop::Required)).await;
    let err = directory
        .provider(&tenant(), "test")
        .await
        .err()
        .expect("refused when the provider is built");
    assert!(matches!(err, OAuthError::Config(_)), "{err:?}");

    let advertising = Idp::advertising_dpop().await;
    let directory =
        tenant_directory(&clock, tenant_record(&advertising, TenantDpop::Required)).await;
    let provider = directory
        .provider(&tenant(), "test")
        .await
        .expect("built")
        .expect("a provider");
    assert!(provider.binds_to_dpop());
}

/// A record stored before the field existed reads as `Advertised`, and the
/// provider built from it binds its tokens where the IdP advertises DPoP and
/// sends Bearer requests where it does not.
#[tokio::test]
async fn a_tenant_record_without_the_field_follows_the_advertisement() {
    let clock = common::test_clock();
    for (idp, binds) in [
        (Idp::advertising_dpop().await, true),
        (Idp::start(json!({})).await, false),
    ] {
        let mut stored = serde_json::to_value(tenant_record(&idp, TenantDpop::Off)).unwrap();
        assert!(
            stored.as_object_mut().unwrap().remove("dpop").is_some(),
            "the serialised record carries the field"
        );
        let record: TenantOAuthProviderRecord = serde_json::from_value(stored).expect("reads");
        assert_eq!(record.dpop, TenantDpop::Advertised);

        let directory = tenant_directory(&clock, record).await;
        let provider = directory
            .provider(&tenant(), "test")
            .await
            .expect("built")
            .expect("a provider");
        assert_eq!(provider.binds_to_dpop(), binds);
    }
}

// ── The ceremony's state ─────────────────────────────────────────────────────

/// A refresh asked of a binding provider without the key is refused before
/// anything is sent, and its audit row says the key was missing: a caller
/// fault, not the IdP rejecting the token.
#[tokio::test]
async fn a_refresh_without_the_key_is_audited_as_a_missing_key() {
    use axess_core::authn::event::AuthFailureReason;
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let authn: Authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(idp.provider(&clock).await)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let err = authn
        .oauth_global()
        .refresh_oauth_token("test", "rt1", "alice-subject", None, None)
        .await
        .expect_err("a bound refresh token is not refreshed without its key");
    assert!(matches!(err, OAuthError::DpopKeyRequired), "{err:?}");
    assert!(idp.requests_to("/token").is_empty(), "nothing was sent");
    let reasons: Vec<_> = identity
        .events()
        .into_iter()
        .filter_map(|e| e.error)
        .collect();
    assert_eq!(reasons, [AuthFailureReason::TokenRefreshDpopKeyMissing]);
}

/// A ceremony that reaches the callback without its DPoP key, for a
/// provider that binds (it started binding after a rediscovery between
/// begin and callback), is refused, audited and cleared: no key is
/// improvised and no token request is sent.
#[tokio::test]
async fn a_ceremony_without_its_dpop_key_is_refused_and_restarts() {
    refused_with_the_stash(None).await;
}

/// A ceremony 0.20 began stashed its key as a bare 32-byte seed, which 0.21
/// restored; it is refused, audited and cleared, never read as a ceremony
/// that stashed no key, and no token request is sent.
#[tokio::test]
async fn a_ceremony_with_an_untagged_dpop_key_is_refused_and_restarts() {
    use base64::Engine as _;
    let seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
    refused_with_the_stash(Some(seed.into())).await;
}

/// Begin a login that stashes a DPoP key, put `stash` in the key's place,
/// and see the callback refused.
async fn refused_with_the_stash(stash: Option<serde_json::Value>) {
    use axess_core::authn::event::AuthFailureReason;
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let authn: Authn = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(idp.provider(&clock).await)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    authn
        .begin_oauth_login("test", &OAuthLoginOptions::default(), &session)
        .await
        .expect("begin");
    assert!(
        session.remove_custom("axess.oauth.dpop_key").await,
        "the case: the binding provider's ceremony stashed a key, now gone"
    );
    if let Some(stash) = stash {
        assert!(session.set_custom("axess.oauth.dpop_key", stash).await);
    }
    let csrf = session
        .get_custom("axess.oauth.csrf_state")
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("csrf");
    idp.mount_token(Some(idp.id_token("unused")), None).await;

    let err = authn
        .finish_oauth_login(
            OAuthCallbackRoute::global("test"),
            "code",
            &csrf,
            None,
            &session,
        )
        .await
        .expect_err("no improvised key");
    assert!(matches!(err, OAuthError::InvalidParameter), "{err:?}");
    assert!(idp.requests_to("/token").is_empty(), "no token request");
    assert!(
        session.get_custom("axess.oauth.csrf_state").await.is_none(),
        "the ceremony is cleared"
    );
    assert!(
        identity
            .events()
            .iter()
            .any(|e| e.error == Some(AuthFailureReason::DpopKeyInvalid)),
        "the refusal is audited"
    );
}

/// The two tenant-bound begins take the same arguments in the same order
/// and stash one binding each, saying whether the provider came from the
/// tenant; the binding is part of the ceremony and cleared with it.
#[tokio::test]
async fn a_tenant_bound_ceremony_keeps_one_binding() {
    let clock = common::test_clock();
    let idp = Idp::advertising_dpop().await;
    let directory = tenant_directory(&clock, tenant_record(&idp, TenantDpop::Advertised)).await;
    let authn: Authn = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .with_oauth_provider(idp.provider(&clock).await)
    .with_tenant_oauth_providers(directory.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let options = OAuthLoginOptions::default();
    let binding = |session: axess_core::session::extractor::AuthSession| async move {
        let state = session.get_custom("axess.oauth.csrf_state").await;
        (
            session.get_custom("axess.oauth.expected_tenant").await,
            state,
        )
    };

    let session = test_session();
    authn
        .begin_oauth_login_with_tenant_provider("test", &options, &tenant(), &session)
        .await
        .expect("begin");
    let (bound, state) = binding(session.clone()).await;
    assert_eq!(
        bound,
        Some(json!({
            "tenant": tenant().to_string(), "provider_from_tenant": true, "state": state
        }))
    );
    assert!(
        session
            .get_custom("axess.oauth.provider_tenant")
            .await
            .is_none(),
        "no second key records the same tenant"
    );

    let session = test_session();
    authn
        .begin_oauth_login_in_tenant("test", &options, &tenant(), &session)
        .await
        .expect("begin");
    let (bound, state) = binding(session.clone()).await;
    assert_eq!(
        bound,
        Some(json!({
            "tenant": tenant().to_string(), "provider_from_tenant": false, "state": state
        }))
    );
    // A new begin replaces the whole ceremony, the binding with it.
    authn
        .begin_oauth_login("test", &options, &session)
        .await
        .expect("begin");
    let (bound, state) = binding(session.clone()).await;
    assert_eq!(
        bound,
        Some(json!({ "tenant": null, "provider_from_tenant": false, "state": state }))
    );
}
