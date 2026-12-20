//! One presentation per request, with a JWT-SVID step whose verifier keeps
//! a replay store: every reader of a request's principal takes the one
//! answer the steps gave, so a gate, a limiter and a handler admit one
//! request and record its `jti` once, and a second request with the same
//! token is refused, at the workload level and at a session level alike.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_clock::SignedDuration;
use axess_clock::testing::{MockClock, Shift};
use axess_factors::jwt::svid::JwtSvidResolver;
use axess_factors::jwt::verifier::{JtiReplayError, JtiReplayStore, JwtVerifier};
use axess_identity::TenantId;
use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header::AUTHORIZATION};
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::get;
use tower::ServiceExt;

use super::{AuthPrincipal, AuthWorkloadPrincipal};
use crate::local_idp::MintClaims;
use crate::middleware::ratelimit::{RateLimitConfig, RateLimiter};
use crate::principal::{Presented, SessionPrincipals, TrustDomain, WorkloadSteps};
use crate::replay::MemoryJtiReplayStore;
use crate::session::MemorySessionStore;
use crate::stack::prelude::*;
use crate::stack::{AuthStack, GateState, Guarded, SessionOnly, Stacked, gate_fn, level};
use crate::testing::fixtures::TEST_PEER;
use crate::testing::local_idp::LocalIdpFixture;

const AUDIENCE: &str = "api.example";

fn acme() -> TenantId {
    TenantId::from_bytes([7u8; 16])
}

/// A replay store that keeps the `jti` of every token it is handed, in
/// order, and asks `inner` to record it.
struct Recorded<S> {
    inner: Arc<S>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl<S> Clone for Recorded<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            seen: self.seen.clone(),
        }
    }
}

impl<S> Recorded<S> {
    fn new(inner: S) -> Self {
        Self {
            inner: Arc::new(inner),
            seen: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("unpoisoned").clone()
    }
}

impl<S: JtiReplayStore> JtiReplayStore for Recorded<S> {
    async fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> Result<(), JtiReplayError> {
        self.seen.lock().expect("unpoisoned").push(jti.to_owned());
        self.inner.check_and_record(sender, jti, ttl).await
    }
}

/// A JWT-SVID of `idp` for `service` of tenant acme, carrying `jti`.
fn svid(idp: &LocalIdpFixture, service: &str, jti: &str) -> String {
    let now = MockClock::reference_time();
    let claims = MintClaims::new(
        format!("spiffe://example.org/{service}/acme"),
        now.plus(SignedDuration::minutes(5)),
    )
    .with_audience(AUDIENCE)
    .with_issued_at(now)
    .with_jwt_id(jti)
    .with_custom_claim("tid", serde_json::json!(acme().to_string()));
    idp.mint_at(&claims, now)
}

fn bearing(token: &str) -> Request<Body> {
    Request::get("/")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .expect("a request")
}

/// The JWT-SVID step over `idp`'s keys, its verifier recording each `jti`
/// in `store`, and the count of the requests it was shown.
fn jwt_svid<S: JtiReplayStore + 'static>(
    idp: &LocalIdpFixture,
    store: S,
) -> (WorkloadSteps, Arc<AtomicUsize>) {
    let verifier = Arc::new(
        JwtVerifier::new(idp.jwks_handle())
            .with_clock(Arc::new(MockClock::at_reference()))
            .with_issuer(idp.issuer())
            .with_audience(AUDIENCE)
            .with_replay_store(store),
    );
    let domain = TrustDomain::new("example.org").expect("a trust domain");
    let count = Arc::new(AtomicUsize::new(0));
    let shown = count.clone();
    let steps = WorkloadSteps::new(move |presented: &Presented<'_>| {
        shown.fetch_add(1, Ordering::SeqCst);
        let header = presented.headers().get(AUTHORIZATION)?.to_str().ok()?;
        let token = header.strip_prefix("Bearer ")?;
        Some(
            JwtSvidResolver::new(verifier.clone(), domain.clone(), token)
                .with_tenant_lookup(|slug| (slug == "acme").then(acme)),
        )
    });
    (steps, count)
}

async fn admit(_: AuthWorkloadPrincipal, request: Request, next: Next) -> Response {
    next.run(request).await
}

async fn any_principal(_: AuthPrincipal) -> &'static str {
    "ok"
}

async fn workload(workload: AuthWorkloadPrincipal) -> String {
    workload.workload_id.to_string()
}

async fn nobody() -> &'static str {
    "ok"
}

fn limit() -> RateLimiter<crate::middleware::ratelimit::limit_key::WorkloadPrincipal> {
    RateLimiter::by_workload(RateLimitConfig::builder().build())
}

fn served_workloads(steps: WorkloadSteps, routes: Router<Stacked<level::Workload>>) -> Router {
    let stack = AuthStack::new((), crate::testing::test_edge());
    let sealed = stack.workloads(steps, routes);
    stack.edge(sealed).serve().into_test_router(TEST_PEER)
}

/// A gate taking the workload, a limiter keyed on it and a handler taking
/// any principal, on one route of the workload level.
fn three_readers_at_the_workload_level(steps: WorkloadSteps) -> Router {
    served_workloads(
        steps,
        Router::new()
            .route("/", get(any_principal))
            .gate(gate_fn(admit))
            .gate(limit()),
    )
}

/// A gate taking the workload and a handler taking any principal, on one
/// guarded route whose sessions add the workload steps.
fn two_readers_at_guarded(steps: WorkloadSteps) -> Router {
    let routes: Router<Stacked<Guarded>> = Router::new()
        .route("/", get(any_principal))
        .gate(gate_fn(admit));
    let stack = AuthStack::new((), crate::testing::test_edge());
    let routes = stack
        .guarded(routes)
        .csrf(crate::testing::test_csrf())
        .sessions(
            crate::testing::test_sessions(MemorySessionStore::new()),
            SessionPrincipals::session_and(steps),
        )
        .expect("the test's settings stand");
    stack.edge(routes).serve().into_test_router(TEST_PEER)
}

async fn status(app: &Router, request: Request<Body>) -> StatusCode {
    app.clone()
        .oneshot(request)
        .await
        .expect("infallible")
        .status()
}

/// One request through `app` is admitted and its `jti` recorded once; the
/// same token again is refused.
async fn admits_once_and_refuses_the_replay<S: JtiReplayStore>(
    app: &Router,
    token: &str,
    store: &Recorded<S>,
) {
    assert_eq!(status(app, bearing(token)).await, StatusCode::OK);
    assert_eq!(store.seen().len(), 1, "one request, one presentation");
    assert_eq!(status(app, bearing(token)).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        store.seen().len(),
        2,
        "the replay was presented once and refused"
    );
}

#[tokio::test]
async fn three_readers_at_the_workload_level_record_one_jti() {
    let idp = LocalIdpFixture::new("https://idp.example");
    let store = Recorded::new(MemoryJtiReplayStore::new());
    let (steps, _) = jwt_svid(&idp, store.clone());
    let app = three_readers_at_the_workload_level(steps);
    admits_once_and_refuses_the_replay(&app, &svid(&idp, "billing", "jti-1"), &store).await;
}

#[tokio::test]
async fn two_readers_at_guarded_record_one_jti() {
    let idp = LocalIdpFixture::new("https://idp.example");
    let store = Recorded::new(MemoryJtiReplayStore::new());
    let (steps, _) = jwt_svid(&idp, store.clone());
    let app = two_readers_at_guarded(steps);
    admits_once_and_refuses_the_replay(&app, &svid(&idp, "billing", "jti-1"), &store).await;
}

#[tokio::test]
async fn a_refused_token_gives_every_reader_one_401_from_one_presentation() {
    let idp = LocalIdpFixture::new("https://idp.example");
    let stranger = LocalIdpFixture::new("https://idp.example");
    let store = Recorded::new(MemoryJtiReplayStore::new());
    let (steps, count) = jwt_svid(&idp, store.clone());
    let app = three_readers_at_the_workload_level(steps);
    let forged = svid(&stranger, "billing", "jti-1");
    assert_eq!(
        status(&app, bearing(&forged)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(count.load(Ordering::SeqCst), 1, "one presentation");
    assert!(store.seen().is_empty(), "a forged token records nothing");
}

#[tokio::test]
async fn a_request_no_reader_asks_presents_nothing() {
    let idp = LocalIdpFixture::new("https://idp.example");
    let store = Recorded::new(MemoryJtiReplayStore::new());
    let (steps, count) = jwt_svid(&idp, store.clone());
    let app = served_workloads(steps, Router::new().route("/", get(nobody)));
    assert_eq!(
        status(&app, bearing(&svid(&idp, "billing", "jti-1"))).await,
        StatusCode::OK
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(store.seen().is_empty());
}

#[tokio::test]
async fn a_request_refused_on_its_session_records_no_jti() {
    let idp = LocalIdpFixture::new("https://idp.example");
    let store = Recorded::new(MemoryJtiReplayStore::new());
    let (steps, count) = jwt_svid(&idp, store.clone());
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route("/", get(any_principal))
        .gate(gate_fn(admit));
    let stack = AuthStack::new((), crate::testing::test_edge());
    // A layer inside the session layer that rebuilds the request without
    // its extensions: the session step finds no session and refuses.
    let routes = stack
        .session_without_csrf(routes)
        .layer(tower::util::MapRequestLayer::new(|request: Request| {
            let (mut parts, body) = request.into_parts();
            parts.extensions = axum::http::Extensions::new();
            Request::from_parts(parts, body)
        }))
        .sessions(
            crate::testing::test_sessions(MemorySessionStore::new()),
            SessionPrincipals::session_and(steps),
        )
        .expect("the test's settings stand");
    let app = stack.edge(routes).serve().into_test_router(TEST_PEER);
    assert_eq!(
        status(&app, bearing(&svid(&idp, "billing", "jti-1"))).await,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert!(store.seen().is_empty());
}

async fn rewrite(
    GateState(token): GateState<HeaderValue>,
    mut request: Request,
    next: Next,
) -> Response {
    request.headers_mut().insert(AUTHORIZATION, token);
    next.run(request).await
}

#[tokio::test]
async fn a_credential_rewritten_after_the_first_reader_is_not_presented_again() {
    let idp = LocalIdpFixture::new("https://idp.example");
    let store = Recorded::new(MemoryJtiReplayStore::new());
    let (steps, count) = jwt_svid(&idp, store.clone());
    let other = HeaderValue::from_str(&format!("Bearer {}", svid(&idp, "reports", "jti-2")))
        .expect("a header value");
    let app = served_workloads(
        steps,
        Router::new()
            .route("/", get(workload))
            .gate(crate::stack::gate_fn_with_state(other, rewrite))
            .gate(limit()),
    );
    let response = app
        .clone()
        .oneshot(bearing(&svid(&idp, "billing", "jti-1")))
        .await
        .expect("infallible");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024)
        .await
        .expect("a body");
    let read = String::from_utf8(body.to_vec()).expect("text");
    assert!(
        read.contains("/billing/"),
        "the first token's workload: {read}"
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert_eq!(store.seen(), vec!["jti-1".to_owned()]);
}

#[cfg(feature = "valkey")]
mod valkey {
    use super::*;
    use crate::replay::ValkeyJtiReplayStore;
    use fred::prelude::*;

    /// A replay store on the shared server, built without asking its
    /// `maxmemory-policy`: these tests count what the readers record, and
    /// the replay store's own tests set that server to evict for a moment,
    /// under a lease these tests do not take, to read how it answers.
    async fn live_store(
        tag: &str,
    ) -> (
        Recorded<ValkeyJtiReplayStore>,
        crate::testing::valkey_sweep::KeySweep,
    ) {
        let client = Client::new(
            Config::from_url(&crate::testing::valkey_sweep::node_url()).expect("url"),
            None,
            None,
            None,
        );
        client.init().await.expect("connect");
        let sweep = crate::testing::valkey_sweep::on_node(tag);
        let store = ValkeyJtiReplayStore::assuming_noeviction(client).with_prefix(sweep.prefix());
        (Recorded::new(store), sweep)
    }

    #[tokio::test]
    #[ignore = "requires a running Valkey (VALKEY_URL)"]
    async fn three_readers_at_the_workload_level_record_one_jti_in_valkey() {
        let idp = LocalIdpFixture::new("https://idp.example");
        let (store, sweep) = live_store("presented_workload").await;
        let (steps, _) = jwt_svid(&idp, store.clone());
        let app = three_readers_at_the_workload_level(steps);
        admits_once_and_refuses_the_replay(&app, &svid(&idp, "billing", "jti-1"), &store).await;
        // The keys the test wrote are removed once it has read them.
        drop(sweep);
    }

    #[tokio::test]
    #[ignore = "requires a running Valkey (VALKEY_URL)"]
    async fn two_readers_at_guarded_record_one_jti_in_valkey() {
        let idp = LocalIdpFixture::new("https://idp.example");
        let (store, sweep) = live_store("presented_guarded").await;
        let (steps, _) = jwt_svid(&idp, store.clone());
        let app = two_readers_at_guarded(steps);
        admits_once_and_refuses_the_replay(&app, &svid(&idp, "billing", "jti-1"), &store).await;
        // The keys the test wrote are removed once it has read them.
        drop(sweep);
    }
}
