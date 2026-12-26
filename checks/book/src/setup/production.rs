//! What the blocks of the production chapters leave out: the hot table of
//! the audit retention, a request with its headers, a client certificate,
//! an application whose people sign in, the clients that call it, the
//! credentials of machine callers and, for the chapters of the
//! introduction, a client of a program that listens on a port.

use std::borrow::Cow;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axess::authn::{
    AuditRetentionSource, AuthEvent, AuthEventBuilder, AuthEventType, FactorOutcome, RequestAudit,
    UserId,
};
use axess::bearer::{BearerConfig, BearerIssuerConfig};
use axess::client_address::TrustedProxies;
use axess::jwt::svid::JwtSvidResolver;
use axess::local_idp::{LocalIdpFixture, MintClaims};
use axess::service_secret::{
    SIGNATURE_HEADER, ServiceSecret, ServiceSecrets, ServiceSigner, SignedRequests,
};
use axess::testing::{MockClock, Shift as _, test_signing_key, user};
use axess::{
    App, AuthSession, AuthStack, Clock as _, Edge, GateState, InMemoryBackend, LimitedLogin,
    LoginIdentified, MemorySessionStore, RateLimitConfig, SessionOnly, Sessionless, SignedDuration,
    Stacked, Timestamp,
};
use axum::body::Body;
use axum::extract::Path;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use axum::{Json, Router};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tower::ServiceExt as _;

use super::authentication::svid_issuer;
use super::factors::Answer;
use super::sessions::{AppState, Browser, LoginError, PROXY, application, serve};

/// The status `app` answers `GET path` with `headers`.
pub async fn status(app: &Router, path: &str, headers: &[(&str, &str)]) -> Answer<u16> {
    let asked = headers
        .iter()
        .fold(Request::builder().uri(path), |asked, (name, value)| {
            asked.header(*name, *value)
        });
    let answer = app.clone().oneshot(asked.body(Body::empty())?).await?;
    Ok(answer.status().as_u16())
}

/// The certificate, in PEM, that a certificate authority named `authority`
/// issues.
pub fn issued_by(authority: &str) -> Result<String, rcgen::Error> {
    let mut params = rcgen::CertificateParams::new(["kiosk-1.example.org".to_owned()])?;
    let name = &mut params.distinguished_name;
    name.push(rcgen::DnType::CommonName, authority);
    let certificate = params.self_signed(&rcgen::KeyPair::generate_for(
        &rcgen::PKCS_ECDSA_P256_SHA256,
    )?)?;
    Ok(certificate.pem())
}

/// A limit of `requests` in each minute.
pub fn per_minute(requests: u32) -> RateLimitConfig {
    RateLimitConfig::builder()
        .max_requests(requests)
        .window(Duration::from_secs(60))
        .build()
}

/// A login form, for the blocks that show only its limit.
#[derive(serde::Deserialize)]
pub struct LoginForm {
    username: String,
}

impl LoginIdentified for LoginForm {
    fn login_identifier(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }

    fn fold(normalised: String) -> String {
        normalised
    }
}

/// The login the limit of a block stands in front of: it answers the name it
/// was reached with, and signs nobody in.
pub async fn login(LimitedLogin(Json(form)): LimitedLogin<Json<LoginForm>>) -> String {
    form.username
}

/// `routes` outside the session, behind a proxy.
pub fn behind_proxy(routes: Router<Stacked<Sessionless>>) -> Router {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::loopback_only()));
    stack.edge(routes).serve().into_test_router(PROXY)
}

/// `routes` inside the session, behind a proxy, in an application of two
/// tenants: `alice` and `bob` of `acme`, and `carol` of `other`.
pub fn two_tenants(routes: Router<Stacked<SessionOnly, AppState>>) -> Answer<Router> {
    let people = InMemoryBackend::new()
        .with_default_tenant("acme", "Acme Inc.")
        .with_default_tenant("other", "Another tenant")
        .with_user_password("alice", "acme", "Sample2+")
        .with_user_password("bob", "acme", "Sample2+")
        .with_user_password("carol", "other", "Sample2+");
    let state = application(people);
    let sessions = state
        .authn
        .sessions(MemorySessionStore::new(), test_signing_key(42))?;
    let routes = routes.route("/sign-in/{tenant}/{name}", get(sign_in));
    Ok(serve(routes, state, sessions)?)
}

async fn sign_in(
    Path((tenant, name)): Path<(String, String)>,
    session: AuthSession,
    App(state): App<AppState>,
    audit: RequestAudit,
) -> Result<String, LoginError> {
    let service = state.authn.with_audit_context(audit);
    let login = service.login_with_password(&name, &tenant, "Sample2+", &session);
    Ok(matches!(login.await?, FactorOutcome::Authenticated).to_string())
}

/// A client of an application behind a proxy, with the headers it sends on
/// each request; the proxy names the address the client calls from.
pub struct Client {
    browser: Browser,
    headers: Vec<(String, String)>,
}

impl Client {
    /// A client that calls `app` from `address`.
    pub fn at(app: &Router, address: &str) -> Self {
        Self {
            browser: Browser::new(app.clone()),
            headers: Vec::new(),
        }
        .with_header("x-forwarded-for", address)
    }

    /// The client, sending the header `name` too.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// A client of [`two_tenants`] that signed `person`, `acme/alice` for
    /// one, in.
    pub async fn signed_in(app: &Router, person: &str) -> Answer<Self> {
        let mut client = Self::at(app, "198.51.100.1");
        if client.browser.get(&format!("/sign-in/{person}")).await? != "true" {
            return Err(format!("{person} was not signed in").into());
        }
        Ok(client)
    }

    /// The status of the answer to `method path` with `body`.
    pub async fn status(
        &mut self,
        method: Method,
        path: &str,
        body: impl Into<Body>,
    ) -> Answer<u16> {
        let mut asked = Request::builder().method(method).uri(path);
        for (name, value) in &self.headers {
            asked = asked.header(name, value);
        }
        let answer = self.browser.send(asked.body(body.into())?).await?;
        Ok(answer.status().as_u16())
    }

    /// How many times `method path` is admitted before the answer is 429.
    pub async fn admitted(&mut self, method: Method, path: &str) -> Answer<u32> {
        self.admitted_with(method, path, String::new()).await
    }

    /// How many logins as `username` [`login`], at `path`, is reached with
    /// before the answer is 429.
    pub async fn logins_admitted(&mut self, path: &str, username: &str) -> Answer<u32> {
        self.headers
            .push(("content-type".to_owned(), "application/json".to_owned()));
        let form = serde_json::json!({ "username": username });
        self.admitted_with(Method::POST, path, form.to_string())
            .await
    }

    async fn admitted_with(&mut self, method: Method, path: &str, body: String) -> Answer<u32> {
        for admitted in 0..1000 {
            match self.status(method.clone(), path, body.clone()).await? {
                200 => {}
                429 => return Ok(admitted),
                other => return Err(format!("{method} {path} was answered {other}").into()),
            }
        }
        Err(format!("{method} {path} has no limit").into())
    }
}

/// The user an API key was issued to, once [`api_key_gate`] found the key.
#[derive(Clone)]
pub struct ApiKeyUser(UserId);

impl ApiKeyUser {
    /// The user's id.
    pub fn id(&self) -> UserId {
        self.0
    }
}

/// The API keys issued, each by its SHA-256 digest: no key is stored.
pub type Keys = Arc<HashMap<[u8; 32], ApiKeyUser>>;

/// Keys issued to users, each given as the key and the user's name.
pub fn api_keys<const N: usize>(issued: [(&str, &str); N]) -> Keys {
    let entry = |(key, name)| (Sha256::digest(key).into(), ApiKeyUser(user(name)));
    Arc::new(issued.map(entry).into())
}

/// The gate of an application's own API keys: it leaves the key's user on
/// the request, and refuses a request with no key it knows.
pub async fn api_key_gate(
    GateState(keys): GateState<Keys>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let key = request.headers().get("x-api-key");
    let user = key.and_then(|key| keys.get(&*Sha256::digest(key.as_bytes())));
    let Some(user) = user.cloned() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    request.extensions_mut().insert(user);
    next.run(request).await
}

/// A client of a server on a loopback port, which keeps the cookies it is
/// given as `curl` does with a jar.
pub struct Curl {
    server: SocketAddr,
    cookie: String,
}

/// An answer to [`Curl`].
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    /// The status.
    pub status: u16,
    /// The names of the headers, in the order sent.
    pub headers: Vec<String>,
    /// The body.
    pub body: String,
}

impl Curl {
    /// A client of `server` with an empty jar.
    pub fn new(server: SocketAddr) -> Self {
        Self {
            server,
            cookie: String::new(),
        }
    }

    /// The answer to `GET path`.
    pub async fn get(&mut self, path: &str) -> Answer<Reply> {
        self.send("GET", path, "").await
    }

    /// The answer to `POST path` with `body`, in JSON.
    pub async fn post(&mut self, path: &str, body: &str) -> Answer<Reply> {
        self.send("POST", path, body).await
    }

    async fn send(&mut self, method: &str, path: &str, body: &str) -> Answer<Reply> {
        let (server, cookie, length) = (self.server, &self.cookie, body.len());
        let request = format!(
            "{method} {path} HTTP/1.1\r\nhost: {server}\r\ncookie: {cookie}\r\n\
             content-type: application/json\r\ncontent-length: {length}\r\n\
             connection: close\r\n\r\n{body}"
        );
        let mut connection = TcpStream::connect(server).await?;
        connection.write_all(request.as_bytes()).await?;
        let mut answer = String::new();
        connection.read_to_string(&mut answer).await?;
        let (head, body) = answer.split_once("\r\n\r\n").ok_or("no head")?;
        let mut lines = head.lines();
        let status = lines.next().and_then(|line| line.split(' ').nth(1));
        let mut headers = Vec::new();
        for (name, value) in lines.filter_map(|line| line.split_once(": ")) {
            if name == "set-cookie" {
                self.cookie = value.split(';').next().unwrap_or_default().to_owned();
            }
            headers.push(name.to_owned());
        }
        Ok(Reply {
            status: status.ok_or("no status")?.parse()?,
            headers,
            body: body.to_owned(),
        })
    }
}

/// What a check of bearer tokens trusts: an issuer whose audience is `api`,
/// and a token of the workload `subject` from it.
pub fn bearer_issuer(subject: &str) -> (BearerConfig, String) {
    let (issuer, clock) = ("https://issuer.example.org", MockClock::at_reference());
    let idp = LocalIdpFixture::new(issuer).with_clock(clock.clone());
    let claims = MintClaims::new(subject, clock.now().plus(SignedDuration::minutes(5)))
        .with_audience("api")
        .with_issued_at(clock.now());
    let trusted = BearerIssuerConfig::new(issuer, "api", Arc::new(idp.jwks().clone()));
    let config = BearerConfig::new(vec![trusted]).with_clock(Arc::new(clock));
    (config, idp.mint(&claims))
}

/// What reads a JWT-SVID from the headers of a request, for the tokens of
/// [`svid_issuer`], and one such token.
pub fn svid_steps() -> Answer<(
    impl Fn(&HeaderMap) -> Option<JwtSvidResolver> + Send + Sync,
    String,
)> {
    let svid = svid_issuer()?;
    let read = move |headers: &HeaderMap| {
        let token = headers.get("authorization")?.to_str().ok()?;
        let token = token.strip_prefix("Bearer ")?;
        let resolver =
            JwtSvidResolver::new(svid.verifier.clone(), svid.trust_domain.clone(), token);
        Some(resolver.with_tenant_lookup(svid.lookup))
    };
    Ok((read, svid.token))
}

/// A service that signs its requests, to the audience `bounces`.
pub struct Mailer {
    /// The secret the route holds.
    pub secrets: ServiceSecrets,
    /// How the route checks the signatures.
    pub signed: SignedRequests,
    signer: ServiceSigner,
    clock: MockClock,
}

impl Mailer {
    /// The service, on a clock that stands still.
    pub fn new() -> Answer<Self> {
        let clock = MockClock::at_reference();
        let secret = ServiceSecret::new("mailer", "8f1c5e0a7b3d4926c1e08b5f7a2d6394")?;
        Ok(Self {
            signer: secret.signer(),
            secrets: ServiceSecrets::new().with(secret),
            signed: SignedRequests::default()
                .audience("bounces")
                .clock(Arc::new(clock.clone())),
            clock,
        })
    }

    /// How many of its requests to `POST path` are admitted before the
    /// answer is 429. No two are alike, as a repeated one is refused.
    pub async fn admitted(&self, app: &Router, path: &str) -> Answer<u32> {
        let at = self.clock.now().unix_seconds();
        for sent in 0..1000_u32 {
            let (post, none, body) = (Method::POST, HeaderMap::new(), sent.to_string());
            let signature =
                self.signer
                    .sign_for("bounces", at, &post, path, &none, body.as_bytes());
            let mut client = Client::at(app, "203.0.113.7")
                .with_header(SIGNATURE_HEADER.as_str(), signature.to_str()?);
            match client.status(post, path, body).await? {
                200 => {}
                429 => return Ok(sent),
                other => return Err(format!("{path} was answered {other}").into()),
            }
        }
        Err(format!("{path} has no limit").into())
    }
}

/// A row of [`HotTable`].
struct Row {
    id: u64,
    event: AuthEvent,
    at: Timestamp,
    archived_at: Option<Timestamp>,
}

/// The hot table of the audit events, in memory, on a clock of its own.
#[derive(Clone)]
pub struct HotTable {
    /// The clock the ages of the rows are measured by.
    pub clock: MockClock,
    rows: Arc<Mutex<Vec<Row>>>,
}

impl HotTable {
    /// A login for each of the `ages`, that many days ago; the rows are
    /// numbered in the order given.
    pub fn with_ages(ages: &[i32]) -> Self {
        let clock = MockClock::at_reference();
        let login = |(id, age): (u64, &i32)| {
            let at = clock.now().checked_sub(SignedDuration::days(*age))?;
            Some(Row {
                id,
                event: AuthEventBuilder::success(AuthEventType::LoginAttempt).build_at(at),
                at,
                archived_at: None,
            })
        };
        let rows = (0..).zip(ages).filter_map(login).collect();
        Self {
            rows: Arc::new(Mutex::new(rows)),
            clock,
        }
    }

    /// The numbers of the rows still in the table.
    pub fn ids(&self) -> Vec<u64> {
        self.on_rows(|rows| rows.iter().map(|row| row.id).collect())
    }

    /// Waits until the table holds only `ids`, for ten seconds at most.
    pub async fn comes_to_hold(&self, ids: &[u64]) -> bool {
        let reached = async {
            while self.ids() != ids {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), reached)
            .await
            .is_ok()
    }

    fn on_rows<T>(&self, read: impl FnOnce(&mut Vec<Row>) -> T) -> T {
        read(&mut self.rows.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl AuditRetentionSource for HotTable {
    type EventId = u64;
    type Error = Infallible;

    async fn select_unarchived_before(
        &self,
        cutoff: Timestamp,
        limit: usize,
    ) -> Result<Vec<(u64, AuthEvent)>, Infallible> {
        Ok(self.on_rows(|rows| {
            rows.sort_by_key(|row| row.at);
            rows.iter()
                .filter(|row| row.archived_at.is_none() && row.at < cutoff)
                .take(limit)
                .map(|row| (row.id, row.event.clone()))
                .collect()
        }))
    }

    async fn mark_archived(&self, ids: &[u64], at: Timestamp) -> Result<(), Infallible> {
        self.on_rows(|rows| {
            for row in rows.iter_mut().filter(|row| ids.contains(&row.id)) {
                row.archived_at = Some(at);
            }
        });
        Ok(())
    }

    async fn purge_hot_archived_before(&self, cutoff: Timestamp) -> Result<u64, Infallible> {
        Ok(self.on_rows(|rows| {
            let before = rows.len();
            rows.retain(|row| row.archived_at.is_none_or(|at| at >= cutoff));
            (before - rows.len()) as u64
        }))
    }
}

/// Holds the audit chapter's listing of the analytics sink to the library's
/// trait, in both directions.
#[macro_export]
macro_rules! same_analytics_sink {
    ($listed:ident) => {
        struct Held<S>(S);
        $crate::same_trait!(::axess::authn::AuthnAnalyticsSink => $listed as Held {
            type Error;
            fn name() -> &'static str;
            async fn record_rich(event: ::axess::authn::RichAuthnEvent) -> Result<(), Self::Error>;
        });
    };
}

/// Holds the audit chapter's listing of the archiver to the library's trait,
/// in both directions.
#[macro_export]
macro_rules! same_archiver {
    ($listed:ident) => {
        struct Held<S>(S);
        $crate::same_trait!(::axess::authn::AuditArchiver => $listed as Held {
            type Error;
            fn name() -> &'static str;
            async fn archive_batch(
                batch: &::axess::authn::ArchiveBatchId,
                events: &[::axess::authn::AuthEvent],
            ) -> Result<(), Self::Error>;
        });
    };
}

/// Holds the architecture chapter's listing of the clock to the library's
/// trait, in both directions.
#[macro_export]
macro_rules! same_clock {
    ($listed:ident) => {
        struct Held<S>(S);
        $crate::same_trait!(::axess::Clock => $listed as Held {
            fn now() -> ::axess::Timestamp;
        });
    };
}

/// Holds the architecture chapter's listing of the random source to the
/// library's trait, in both directions.
#[macro_export]
macro_rules! same_rng {
    ($listed:ident) => {
        struct Held<S>(S);
        $crate::same_trait!(::axess::SecureRng => $listed as Held {
            fn fill_bytes(dest: &mut [u8]) -> ();
        });
    };
}
