//! An identity provider on loopback, with one client and one user.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axess::authn::{FactorSecret, TenantId};
use axess::federation::oauth::{
    ClientAssertionSigner, DpopAlgorithms, DpopVerifyRequest, EgressPolicy, FapiConfig,
    MemoryJtiCache, OAuthError, OAuthProvider, OAuthProviderBuilder, OAuthProviderConfig,
    TenantClientCredential, TenantOAuthProviderRecord, verify_dpop_proof,
};
use axess::local_idp::{LocalIdpFixture, LocalIdpSigningKey, MintClaims};
use axess::testing::Shift as _;
use axess::{Clock as _, SignedDuration, SystemClock};
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use jsonwebtoken::Algorithm;
use serde_json::{Value, json};

/// The client the identity provider knows.
pub const CLIENT_ID: &str = "example-api";
/// Its secret.
pub const CLIENT_SECRET: &str = "example-secret";
/// A private key of the client, the development key of the FAPI example.
pub const CLIENT_KEY: &str =
    include_str!("../../../../../examples/fapi/keycloak/dev-client-key.pem");
/// `example-api:example-secret`
const CLIENT_BASIC: &str = "Basic ZXhhbXBsZS1hcGk6ZXhhbXBsZS1zZWNyZXQ=";

/// An identity provider whose one user, the subject `idp-alice`, signs in as
/// soon as she is sent there. It advertises DPoP and PAR, authenticates its
/// client by the secret or by an assertion it does not check, and answers
/// `/data` to a token whose DPoP proof verifies.
#[derive(Clone)]
pub struct Idp {
    tokens: Arc<LocalIdpFixture>,
    seen: Arc<Mutex<Seen>>,
    proofs: Arc<MemoryJtiCache>,
}

/// What the identity provider remembers.
#[derive(Default)]
struct Seen {
    pushed: Option<HashMap<String, String>>,
    nonce: Option<String>,
    revoked: Vec<String>,
}

/// What a callback URL carries.
pub struct Callback {
    /// The authorization code.
    pub code: String,
    /// The state the login began with.
    pub state: String,
    /// The issuer.
    pub iss: String,
}

impl Idp {
    /// Serves until the process ends, and installs the TLS provider the
    /// library's clients run on.
    pub async fn start() -> Result<Self, Box<dyn std::error::Error>> {
        axess::tls::install_default_provider()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let issuer = format!("http://{}", listener.local_addr()?);
        let key = LocalIdpSigningKey::generate_es256().with_key_id("idp-1");
        let idp = Self {
            tokens: Arc::new(LocalIdpFixture::with_signing_key(issuer, key)),
            seen: Arc::default(),
            proofs: Arc::new(MemoryJtiCache::new()),
        };
        let routes = Router::new()
            .route("/.well-known/openid-configuration", get(metadata))
            .route("/jwks", get(jwks))
            .route("/par", post(par))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .route("/revoke", post(revoke))
            .route("/data", get(protected_resource))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, routes).await });
        Ok(idp)
    }

    /// Its issuer, which is the base of its URLs.
    pub fn issuer(&self) -> &str {
        self.tokens.issuer()
    }

    /// The policy that lets a client reach it.
    pub fn egress() -> EgressPolicy {
        EgressPolicy::screened_allowing_loopback_http()
    }

    /// The provider `name` over it, as discovery returns it.
    pub async fn discover(&self, name: &str) -> Result<OAuthProviderBuilder, OAuthError> {
        let redirect = format!("https://app.example.com/auth/callback/{name}");
        OAuthProviderConfig::discover_screened(
            name,
            self.issuer(),
            CLIENT_ID,
            CLIENT_SECRET,
            &redirect,
            Self::egress(),
        )
        .await
    }

    /// The provider `bank` over it under the FAPI profile, whose client
    /// authenticates with [`CLIENT_KEY`].
    pub async fn fapi_provider(&self) -> Result<impl OAuthProvider, Box<dyn std::error::Error>> {
        let signer = ClientAssertionSigner::from_pem(CLIENT_ID, CLIENT_KEY, Algorithm::ES256)?;
        let discovered = self.discover("bank").await?;
        let provider = discovered
            .with_private_key_jwt(signer)
            .with_fapi(FapiConfig::default())
            .build()?;
        Ok(provider)
    }

    /// The provider `name` of `tenant` over it: `client_id` with `secret`,
    /// which is empty for a public client.
    pub fn record(
        &self,
        tenant: TenantId,
        name: &str,
        (client_id, secret): (&str, &str),
    ) -> TenantOAuthProviderRecord {
        TenantOAuthProviderRecord {
            tenant_id: tenant,
            name: name.to_owned(),
            issuer: self.issuer().to_owned(),
            client_id: client_id.to_owned(),
            redirect_url: format!("https://app.example.com/auth/callback/{tenant}/{name}"),
            scopes: vec!["openid".to_owned(), "profile".to_owned()],
            credential: TenantClientCredential::Secret(FactorSecret::Plain(secret.into())),
            dpop: Default::default(),
            kind: None,
            id_tokens: Default::default(),
            dpop_algorithm: None,
            revision: 0,
        }
    }

    /// The user follows `authorize_url`, signs in and is sent back.
    pub fn sign_in(&self, authorize_url: &str) -> Result<Callback, Box<dyn std::error::Error>> {
        let url: axum::http::Uri = authorize_url.parse()?;
        let Query(mut asked) = Query::<HashMap<String, String>>::try_from_uri(&url)?;
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if asked.contains_key("request_uri") {
            asked = seen.pushed.take().ok_or("no request was pushed")?;
        }
        seen.nonce = asked.remove("nonce");
        Ok(Callback {
            code: "code-1".to_owned(),
            state: asked.remove("state").ok_or("no state")?,
            iss: self.issuer().to_owned(),
        })
    }

    /// The logout token it sends when the user's session at it ends.
    pub fn logout_token(&self) -> String {
        let event = json!({ "http://schemas.openid.net/event/backchannel-logout": {} });
        let claims = self
            .claims()
            .with_jwt_id("logout-1")
            .with_custom_claim("events", event);
        self.tokens.mint(&claims)
    }

    /// The tokens revoked at it, in order.
    pub fn revoked(&self) -> Vec<String> {
        let seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.revoked.clone()
    }

    /// What every token about the user says.
    fn claims(&self) -> MintClaims {
        let now = SystemClock.now();
        MintClaims::new("idp-alice", now.plus(SignedDuration::minutes(5)))
            .with_audience(CLIENT_ID)
            .with_issued_at(now)
            .with_custom_claim("sid", json!("idp-session-1"))
    }
}

async fn metadata(State(idp): State<Idp>) -> Json<Value> {
    let issuer = idp.issuer();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "revocation_endpoint": format!("{issuer}/revoke"),
        "pushed_authorization_request_endpoint": format!("{issuer}/par"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "dpop_signing_alg_values_supported": ["ES256"],
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks(State(idp): State<Idp>) -> String {
    idp.tokens.jwks_json()
}

async fn par(State(idp): State<Idp>, Form(form): Form<HashMap<String, String>>) -> Response {
    idp.seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pushed = Some(form);
    let answer = json!({ "request_uri": "urn:ietf:params:oauth:request_uri:1", "expires_in": 60 });
    (StatusCode::CREATED, Json(answer)).into_response()
}

async fn token(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let refused =
        |status: StatusCode, error: &str| (status, Json(json!({ "error": error }))).into_response();
    let by_secret = headers
        .get(header::AUTHORIZATION)
        .is_some_and(|sent| sent == CLIENT_BASIC);
    if !by_secret && !form.contains_key("client_assertion") {
        return refused(StatusCode::UNAUTHORIZED, "invalid_client");
    }
    let sent = |name: &str| form.get(name).map(String::as_str);
    let token_type = match headers.contains_key("DPoP") {
        true => "DPoP",
        false => "Bearer",
    };
    let nonce = {
        let mut seen = idp.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.nonce.take()
    };
    match (sent("code"), sent("refresh_token"), nonce) {
        (Some("code-1"), None, Some(nonce)) => {
            let id_token = idp.claims().with_custom_claim("nonce", json!(nonce));
            Json(json!({
                "access_token": "access-1",
                "refresh_token": "refresh-1",
                "token_type": token_type,
                "expires_in": 300,
                "id_token": idp.tokens.mint(&id_token),
            }))
            .into_response()
        }
        (None, Some("refresh-1"), _) => Json(json!({
            "access_token": "access-2",
            "refresh_token": "refresh-2",
            "token_type": token_type,
            "expires_in": 300,
        }))
        .into_response(),
        _ => refused(StatusCode::BAD_REQUEST, "invalid_grant"),
    }
}

async fn userinfo(headers: HeaderMap) -> Response {
    match access_token(&headers) {
        Some(_) => {
            Json(json!({ "sub": "idp-alice", "email": "alice@example.com" })).into_response()
        }
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn revoke(State(idp): State<Idp>, Form(mut form): Form<HashMap<String, String>>) {
    let mut seen = idp.seen.lock().unwrap_or_else(PoisonError::into_inner);
    seen.revoked.extend(form.remove("token"));
}

/// A resource server's answer to an access token bound to a key.
async fn protected_resource(State(idp): State<Idp>, headers: HeaderMap) -> Response {
    let proof = headers.get("DPoP").and_then(|proof| proof.to_str().ok());
    let request = DpopVerifyRequest {
        proof_jwt: proof.unwrap_or_default(),
        htm: "GET",
        htu: &format!("{}/data", idp.issuer()),
        access_token: access_token(&headers),
        max_iat_skew: Duration::from_secs(60),
        jti_cache: idp.proofs.as_ref(),
        algorithms: DpopAlgorithms::default(),
    };
    match verify_dpop_proof(request, SystemClock.now()) {
        Ok(_) => "the user's data".into_response(),
        Err(_) => StatusCode::UNAUTHORIZED.into_response(),
    }
}

/// The access token of a request, one of those handed out.
fn access_token(headers: &HeaderMap) -> Option<&str> {
    let (_, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    token.starts_with("access-").then_some(token)
}
