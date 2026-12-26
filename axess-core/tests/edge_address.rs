//! The edge's address layer observed through a served test router: the
//! address on every kind of listener, the 400 on a listener whose
//! connections carry no peer address, and the names a source is written
//! under.
//!
//! The walk itself is tested beside its module; these pin what only a
//! request through the stack can see.

#![cfg(all(feature = "memory", feature = "testing"))]

use axess_core::authn::event::IpSource;
use axess_core::client_address::{ClientAddress, Source, TrustedProxies};
use axess_core::session::{
    data::SessionData,
    extractor::AuthSession,
    id::SessionKey,
    layer::Sessions,
    store::{CycleOutcome, MemorySessionStore, SessionStore},
};
use axess_core::stack::{AuthStack, Edge, EdgeProfile, Served, Sessionless, StackError, Stacked};
use axess_core::stack::{Peer, UnixPeer};
use axess_testing::mock_tracing::TracingCapture;
use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tower::ServiceExt;

/// What the handler saw, as "<address> <source>".
async fn seen(address: ClientAddress) -> String {
    format!("{} {}", address.ip(), address.source())
}

fn served<E: EdgeProfile>(edge: E) -> Served<E::Peer> {
    let routes: Router<Stacked<Sessionless, (), E>> = Router::new().route("/", get(seen));
    AuthStack::new((), edge).edge(routes).serve()
}

fn tcp(peer: &str) -> SocketAddr {
    peer.parse().expect("a socket address")
}

/// Send one request with `headers` (each a line, in order) and return the
/// status and body.
async fn send(app: Router, headers: &[(&str, &str)]) -> (StatusCode, String) {
    let mut req = Request::builder().uri("/");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let req = req.body(Body::empty()).expect("a valid request");
    let res = app.oneshot(req).await.expect("the router is infallible");
    let status = res.status();
    let body = res.into_body().collect().await.expect("a body").to_bytes();
    (status, String::from_utf8(body.to_vec()).expect("utf-8"))
}

fn ok(body: &str) -> (StatusCode, String) {
    (StatusCode::OK, body.to_owned())
}

fn refused(body: &str) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, body.to_owned())
}

// ── TCP ──────────────────────────────────────────────────────────────────────

/// Behind a trusted proxy the edge walks the chain, and the handler reads
/// the client it found, marked as forwarded.
#[tokio::test]
async fn the_edge_hands_the_handler_the_forwarded_client() {
    let app =
        served(Edge::new(TrustedProxies::loopback_only())).into_test_router(tcp("127.0.0.1:40000"));
    assert_eq!(
        send(app, &[("X-Forwarded-For", "198.51.100.7")]).await,
        ok("198.51.100.7 forwarded")
    );
}

/// A peer the deployment does not trust is the answer, and the forged
/// chain it sent is not read.
#[tokio::test]
async fn the_edge_ignores_the_chain_of_an_untrusted_peer() {
    let app = served(Edge::new(TrustedProxies::loopback_only()))
        .into_test_router(tcp("203.0.113.9:40000"));
    assert_eq!(
        send(app, &[("X-Forwarded-For", "198.51.100.7")]).await,
        ok("203.0.113.9 peer")
    );
}

/// The test router's peer stands in only for a request that names none: a
/// request carrying its own connect info keeps it.
#[tokio::test]
async fn a_request_s_own_connect_info_is_kept() {
    let app =
        served(Edge::new(TrustedProxies::default())).into_test_router(tcp("203.0.113.9:40000"));
    let mut req = Request::builder().uri("/").body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(tcp("198.51.100.20:5000")));
    let res = app.oneshot(req).await.unwrap();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"198.51.100.20 peer");
}

/// An address source of the application's that names none falls back to
/// the peer, which a TCP connection always has; one that names an address
/// is the answer, marked as supplied.
#[tokio::test]
async fn a_supplied_address_falls_back_to_the_peer() {
    let none = served(Edge::supplied::<SocketAddr>(|_, _| None))
        .into_test_router(tcp("203.0.113.9:40000"));
    assert_eq!(send(none, &[]).await, ok("203.0.113.9 peer"));

    let named = served(Edge::supplied::<SocketAddr>(|headers, _| {
        headers
            .get("CF-Connecting-IP")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok())
    }))
    .into_test_router(tcp("203.0.113.9:40000"));
    assert_eq!(
        send(named, &[("CF-Connecting-IP", "198.51.100.7")]).await,
        ok("198.51.100.7 supplied")
    );
}

// ── Unix sockets ─────────────────────────────────────────────────────────────

fn unix(proxies: TrustedProxies) -> Router {
    served(Edge::unix(proxies).expect("a private transport")).into_test_router(UnixPeer)
}

/// A Unix socket's connections have no peer address, so the client is the
/// proxy's chain, read with every connection trusted as the proxy.
#[tokio::test]
async fn a_unix_edge_reads_the_forwarded_client() {
    assert_eq!(
        send(
            unix(TrustedProxies::private_transport()),
            &[("X-Forwarded-For", "203.0.113.9")]
        )
        .await,
        ok("203.0.113.9 forwarded")
    );
}

/// A set that can answer for no connection without a peer is refused when
/// the edge is built, never on a request.
#[test]
fn a_unix_edge_needs_a_private_transport() {
    assert_eq!(
        Edge::unix(TrustedProxies::loopback_only()).err(),
        Some(StackError::UnixEdgeNeedsPrivateTransport)
    );
    assert!(UnixPeer.ip().is_none());
}

/// A store that counts every call that reaches it.
#[derive(Clone, Default)]
struct CountingStore {
    inner: MemorySessionStore,
    calls: Arc<AtomicUsize>,
}

impl CountingStore {
    fn count(&self) {
        self.calls.fetch_add(1, Ordering::SeqCst);
    }
}

impl SessionStore for CountingStore {
    type Error = <MemorySessionStore as SessionStore>::Error;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        MemorySessionStore::is_unreadable_row(error)
    }

    async fn find_sessions_for_user(
        &self,
        user: &axess_core::authn::ids::UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        self.count();
        self.inner.find_sessions_for_user(user, limit).await
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        self.count();
        self.inner.load(key).await
    }

    async fn save(
        &self,
        key: &SessionKey,
        d: &SessionData,
        ttl: Duration,
    ) -> Result<(), Self::Error> {
        self.count();
        self.inner.save(key, d, ttl).await
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        self.count();
        self.inner.delete(key).await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        d: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        self.count();
        self.inner.cycle(old, new, d, ttl, require_old).await
    }

    async fn update(
        &self,
        key: &SessionKey,
        d: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Self::Error> {
        self.count();
        self.inner.update(key, d, ttl).await
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<axess_core::session::store::ConditionalUpdate, Self::Error> {
        self.count();
        self.inner
            .update_if_revision(key, expected_revision, data, ttl)
            .await
    }

    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        self.inner.prune_expired().await
    }
}

/// A Unix edge over a router whose session layer writes a session on every
/// request, so a request the session layer handled reaches the store.
fn unix_with_sessions(store: CountingStore) -> Router {
    let clock = axess_core::testing::fixtures::test_clock();
    let sessions = Sessions::new(
        store,
        axess_core::testing::test_signing_key(42),
        axess_core::MemorySessionRegistry::new()
            .with_clock(Arc::new(clock.clone()))
            .handle(),
        axess_core::session::UnrecordedSessionEnds::insecure(),
    )
    .with_clock(clock)
    .with_secure(false);
    let edge = Edge::unix(TrustedProxies::private_transport()).expect("a private transport");
    let stack = AuthStack::new((), edge);
    let routes = stack
        .session_without_csrf(Router::new().route(
            "/",
            get(|session: AuthSession| async move {
                assert!(session.set_custom("seen", serde_json::json!(true)).await);
                "written"
            }),
        ))
        .sessions(
            sessions,
            axess_core::principal::SessionPrincipals::session(),
        )
        .unwrap();
    stack.edge(routes).serve().into_test_router(UnixPeer)
}

/// A request the proxy did not label is refused with 400 at the edge,
/// before the session layer: the store sees nothing. The body names the
/// missing header; the first refusal logs one error naming both headers,
/// both nginx lines and the assertion that reads `X-Real-IP`, and the next
/// logs at debug.
#[tokio::test]
async fn an_unlabelled_request_on_a_unix_edge_is_refused_before_the_session() {
    let store = CountingStore::default();
    let app = unix_with_sessions(store.clone());

    assert_eq!(
        send(app.clone(), &[("X-Forwarded-For", "203.0.113.9")]).await,
        ok("written")
    );
    let handled = store.calls.load(Ordering::SeqCst);
    assert!(handled > 0, "a labelled request reaches the session store");

    let capture = TracingCapture::install();
    let expected = refused("no client address: the proxy did not set X-Forwarded-For");
    assert_eq!(send(app.clone(), &[]).await, expected);
    assert_eq!(send(app, &[]).await, expected);
    assert_eq!(
        store.calls.load(Ordering::SeqCst),
        handled,
        "a refused request never reaches the session layer"
    );

    let events: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.target == "axess::client_address")
        .collect();
    let errors: Vec<_> = events
        .iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .collect();
    let debugs: Vec<_> = events
        .iter()
        .filter(|e| e.level == tracing::Level::DEBUG)
        .collect();
    assert_eq!(errors.len(), 1, "{events:?}");
    assert_eq!(debugs.len(), 1, "{events:?}");
    for needle in [
        "X-Forwarded-For",
        "X-Real-IP",
        "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
        "proxy_set_header X-Real-IP $remote_addr;",
        "proxy_overwrites_real_ip()",
    ] {
        assert!(
            errors[0].message.contains(needle),
            "{needle}: {}",
            errors[0]
        );
    }
}

/// An nginx that sets only `X-Real-IP $remote_addr` meets the 400 until the
/// edge says the proxy overwrites the header, and then the header is the
/// client.
#[tokio::test]
async fn x_real_ip_alone_needs_the_operator_s_assertion() {
    let real_ip = [("X-Real-IP", "203.0.113.9")];
    assert_eq!(
        send(unix(TrustedProxies::private_transport()), &real_ip).await,
        refused("no client address: the proxy did not set X-Forwarded-For")
    );
    let asserted = TrustedProxies::private_transport().proxy_overwrites_real_ip();
    assert_eq!(
        send(unix(asserted.clone()), &real_ip).await,
        ok("203.0.113.9 forwarded")
    );
    assert_eq!(
        send(unix(asserted), &[]).await,
        refused("no client address: the proxy set neither X-Forwarded-For nor X-Real-IP")
    );
}

/// Each way a proxy's labels can fail has its own sentence, and no body
/// holds a value the request sent.
#[tokio::test]
async fn each_unreadable_label_has_its_own_sentence() {
    type Case = (
        TrustedProxies,
        Vec<(&'static str, &'static str)>,
        &'static str,
    );
    let cases: [Case; 3] = [
        (
            TrustedProxies::private_transport(),
            vec![("X-Forwarded-For", "203.0.113.9, not-an-address")],
            "no client address: X-Forwarded-For could not be read",
        ),
        (
            TrustedProxies::private_transport()
                .with_cidrs(["10.0.0.0/8"])
                .unwrap(),
            vec![("X-Forwarded-For", "10.0.0.7, 10.0.0.8")],
            "no client address: every X-Forwarded-For entry is a trusted proxy",
        ),
        (
            TrustedProxies::private_transport().proxy_overwrites_real_ip(),
            vec![("X-Real-IP", "203.0.113.9"), ("X-Real-IP", "198.51.100.7")],
            "no client address: X-Real-IP must be exactly one address",
        ),
    ];
    for (proxies, headers, sentence) in cases {
        let (status, body) = send(unix(proxies), &headers).await;
        assert_eq!((status, body.as_str()), (StatusCode::BAD_REQUEST, sentence));
        for (_, value) in &headers {
            for part in value.split(", ") {
                assert!(!body.contains(part), "{body:?} holds {part:?}");
            }
        }
    }
}

/// An address source over a peer with no address that names none is
/// refused as an unlabelled request is.
#[tokio::test]
async fn a_supplied_source_over_a_unix_peer_that_names_none_is_refused() {
    let app = served(Edge::supplied::<UnixPeer>(|_, _| None)).into_test_router(UnixPeer);
    assert_eq!(
        send(app, &[("X-Forwarded-For", "203.0.113.9")]).await,
        refused("no client address: the edge's address source named none")
    );
}

// ── The names a source is written under ──────────────────────────────────────

/// The stored names, pinned: they end up in audit rows that outlive the
/// code. `Display`, `as_str` and the serde form agree on each, and each reads
/// back as itself.
#[test]
fn source_names_are_pinned_in_every_form() {
    let stored = [
        (IpSource::Unknown, "unknown"),
        (IpSource::Peer, "peer"),
        (IpSource::Forwarded, "forwarded"),
        (IpSource::Supplied, "supplied"),
    ];
    for (source, name) in stored {
        assert_eq!(source.as_str(), name);
        assert_eq!(source.to_string(), name);
        let json = serde_json::to_string(&source).expect("serialises");
        assert_eq!(json, format!("\"{name}\""));
        assert_eq!(
            serde_json::from_str::<IpSource>(&json).expect("reads back"),
            source
        );
    }
    assert_eq!(IpSource::default(), IpSource::Unknown);

    let live = [
        (Source::Peer, "peer"),
        (Source::Forwarded, "forwarded"),
        (Source::Supplied, "supplied"),
    ];
    for (source, name) in live {
        assert_eq!(source.as_str(), name);
        assert_eq!(source.to_string(), name);
        assert_eq!(
            IpSource::from(source).as_str(),
            name,
            "stored as its namesake"
        );
    }
}

/// An edge tells its first refusal for a reason at error and every later one
/// at debug, however many follow: an operator sees the fault on the first request it
/// costs, and a proxy that labels nothing does not flood the log.
#[tokio::test]
async fn the_first_refusal_for_a_reason_is_its_only_error_line() {
    let app = unix(TrustedProxies::private_transport());
    let capture = TracingCapture::install();
    for _ in 0..3 {
        assert_eq!(send(app.clone(), &[]).await.0, StatusCode::BAD_REQUEST);
    }
    let levels: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.target == "axess::client_address")
        .map(|e| e.level)
        .collect();
    assert_eq!(
        levels,
        [
            tracing::Level::ERROR,
            tracing::Level::DEBUG,
            tracing::Level::DEBUG
        ]
    );
}

/// Each reason has an error line of its own: a caller who sends a chain that
/// cannot be read does not spend the line that names a proxy which labels
/// nothing.
#[tokio::test]
async fn a_refusal_for_another_reason_has_its_own_error_line() {
    let app = unix(TrustedProxies::private_transport());
    let capture = TracingCapture::install();
    for _ in 0..2 {
        send(app.clone(), &[("X-Forwarded-For", "no address")]).await;
        send(app.clone(), &[]).await;
    }
    let errors: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .map(|e| e.message)
        .collect();
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].contains("reason=unreadable_chain"), "{errors:?}");
    assert!(errors[1].contains("reason=no_forwarded_for"), "{errors:?}");
}

/// The error line of an edge with an address source of the application's
/// names that source as what to change, and not the headers of a proxy,
/// which this edge never reads.
#[tokio::test]
async fn a_refusal_of_a_supplied_source_names_the_source_and_no_proxy_header() {
    let app = served(Edge::supplied::<UnixPeer>(|_, _| None)).into_test_router(UnixPeer);
    let capture = TracingCapture::install();
    assert_eq!(send(app, &[]).await.0, StatusCode::BAD_REQUEST);
    let errors: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    let line = &errors[0].message;
    assert!(line.contains("address supplier"), "{line}");
    assert!(line.contains("reason=supplied_none"), "{line}");
    assert!(!line.contains("proxy_set_header"), "{line}");
}
