//! The client certificate chain on the edge: the two sources, what reads
//! it, and that the source is called only where a chain is read.

#![cfg(all(feature = "mtls", feature = "testing"))]

use axess_core::TenantId;
use axess_core::client_address::TrustedProxies;
use axess_core::principal::{
    AuthWorkloadPrincipal, CliResolver, MockResolver, Presented, Principal, TrustDomain,
    WorkloadSteps,
};
use axess_core::stack::prelude::*;
use axess_core::stack::{
    AuthStack, CertificateDer, CertifiedPeer, Edge, IpPeer, Peer, PeerCertificates, Sessionless,
    Stacked, gate_fn, level,
};
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http_body_util::BodyExt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

/// The terminator in front, the only peer whose header `f` reads.
const TERMINATOR: &str = "203.0.113.10:443";

fn certificate(der: &[u8]) -> CertificateDer<'static> {
    CertificateDer::from(der.to_vec())
}

/// A terminator's header as `f` reads it: `leaf` is a chain of one,
/// `empty` an empty chain, from the terminator's peer only.
fn from_terminator(headers: &HeaderMap, peer: &SocketAddr) -> Option<Vec<CertificateDer<'static>>> {
    if *peer != TERMINATOR.parse::<SocketAddr>().unwrap() {
        return None;
    }
    match headers.get("x-test-client-cert")?.to_str().ok()? {
        "leaf" => Some(vec![certificate(b"leaf")]),
        "empty" => Some(Vec::new()),
        _ => None,
    }
}

async fn chain_length(certificates: PeerCertificates) -> String {
    certificates.chain().len().to_string()
}

async fn maybe_chain(certificates: Option<PeerCertificates>) -> String {
    certificates.map_or_else(|| "none".to_owned(), |c| c.chain().len().to_string())
}

async fn reads_the_chain(certificates: PeerCertificates, request: Request, next: Next) -> Response {
    assert!(!certificates.chain().is_empty());
    next.run(request).await
}

type Supplied = Edge<SocketAddr, (), (), axess_core::stack::Certificates>;

fn supplied_router(
    f: impl Fn(&HeaderMap, &SocketAddr) -> Option<Vec<CertificateDer<'static>>> + Send + Sync + 'static,
) -> Router {
    let edge = Edge::new(TrustedProxies::default()).supplied_certificates(f);
    let routes: Router<Stacked<Sessionless, (), Supplied>> = Router::new()
        .route("/gated", get(chain_length).gate(gate_fn(reads_the_chain)))
        .route("/optional", get(maybe_chain))
        .route("/plain", get(|| async { "plain" }));
    AuthStack::new((), edge)
        .edge(routes)
        .serve()
        .into_test_router(TERMINATOR.parse().unwrap())
}

async fn send(
    app: Router,
    path: &str,
    peer: Option<&str>,
    cert: Option<&str>,
) -> (StatusCode, String) {
    let mut req = Request::builder().uri(path);
    if let Some(value) = cert {
        req = req.header("x-test-client-cert", value);
    }
    let mut req = req.body(Body::empty()).unwrap();
    if let Some(peer) = peer {
        req.extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    }
    let res = app.oneshot(req).await.unwrap();
    let status = res.status();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Under `supplied_certificates(f)`, a gate taking `PeerCertificates` sees
/// the chain the terminator passed. Another peer's header, a request with
/// none and an empty chain each meet the extractor's 401, and
/// `Option<PeerCertificates>` reads `None` for each.
#[tokio::test]
async fn a_supplied_chain_reaches_its_readers_only_from_the_terminator() {
    let app = supplied_router(from_terminator);
    assert_eq!(
        send(app.clone(), "/gated", None, Some("leaf")).await,
        (StatusCode::OK, "1".to_owned())
    );
    for (peer, cert) in [
        (Some("198.51.100.7:5000"), Some("leaf")),
        (None, None),
        (None, Some("empty")),
    ] {
        assert_eq!(
            send(app.clone(), "/gated", peer, cert).await.0,
            StatusCode::UNAUTHORIZED,
            "{peer:?} {cert:?}"
        );
        assert_eq!(
            send(app.clone(), "/optional", peer, cert).await,
            (StatusCode::OK, "none".to_owned()),
            "{peer:?} {cert:?}"
        );
    }
}

/// A connect-info type filled from a TLS acceptor in process.
#[derive(Clone)]
struct TlsPeer {
    address: SocketAddr,
    chain: Option<Arc<[CertificateDer<'static>]>>,
}

impl Peer for TlsPeer {
    fn ip(&self) -> Option<IpAddr> {
        Some(self.address.ip())
    }
}

impl IpPeer for TlsPeer {
    fn peer_ip(&self) -> IpAddr {
        self.address.ip()
    }
}

impl CertifiedPeer for TlsPeer {
    fn certificates(&self) -> Option<Arc<[CertificateDer<'static>]>> {
        self.chain.clone()
    }
}

/// Under `peer_certificates()`, the chain is the connect info's own.
#[tokio::test]
async fn the_peer_s_own_chain_reaches_its_readers() {
    let tls = |chain: Option<Vec<CertificateDer<'static>>>| {
        let edge = Edge::with_peer::<TlsPeer>(TrustedProxies::default()).peer_certificates();
        let routes: Router<Stacked<Sessionless, (), _>> = Router::new()
            .route("/gated", get(chain_length).gate(gate_fn(reads_the_chain)))
            .route("/optional", get(maybe_chain));
        AuthStack::new((), edge)
            .edge(routes)
            .serve()
            .into_test_router(TlsPeer {
                address: "198.51.100.7:5000".parse().unwrap(),
                chain: chain.map(Arc::from),
            })
    };
    let presented = tls(Some(vec![
        certificate(b"leaf"),
        certificate(b"intermediate"),
    ]));
    assert_eq!(
        send(presented, "/gated", None, None).await,
        (StatusCode::OK, "2".to_owned())
    );
    assert_eq!(
        send(tls(None), "/gated", None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(tls(Some(Vec::new())), "/optional", None, None).await,
        (StatusCode::OK, "none".to_owned())
    );
}

/// The source is called by the chain's readers, not by the edge: a route
/// that reads no chain never calls it, a request whose gate and handler
/// both read the chain calls it once, and a request the edge slot refuses
/// calls it not at all.
#[tokio::test]
async fn the_source_is_called_only_where_a_chain_is_read() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counting = {
        let calls = calls.clone();
        move |headers: &HeaderMap, peer: &SocketAddr| {
            calls.fetch_add(1, Ordering::SeqCst);
            from_terminator(headers, peer)
        }
    };
    let app = supplied_router(counting);
    for _ in 0..3 {
        assert_eq!(
            send(app.clone(), "/plain", None, Some("leaf")).await.0,
            StatusCode::OK
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0, "no reader, no call");

    assert_eq!(
        send(app, "/gated", None, Some("leaf")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the gate's read is kept for the handler"
    );

    let refused = Arc::new(AtomicUsize::new(0));
    let counting = {
        let refused = refused.clone();
        move |headers: &HeaderMap, peer: &SocketAddr| {
            refused.fetch_add(1, Ordering::SeqCst);
            from_terminator(headers, peer)
        }
    };
    let edge = Edge::new(TrustedProxies::default()).supplied_certificates(counting);
    let routes: Router<Stacked<Sessionless, (), Supplied>> =
        Router::new().route("/gated", get(chain_length));
    let app = AuthStack::new((), edge)
        .edge(routes)
        .gate(gate_fn(|_: Request, _: Next| async {
            StatusCode::FORBIDDEN.into_response()
        }))
        .serve()
        .into_test_router(TERMINATOR.parse().unwrap());
    assert_eq!(
        send(app, "/gated", None, Some("leaf")).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        refused.load(Ordering::SeqCst),
        0,
        "refused before any reader"
    );
}

/// A gate in the edge slot reads the chain: the bare edge keeps the
/// certificate source.
#[tokio::test]
async fn an_edge_slot_gate_reads_the_chain() {
    let edge = Edge::new(TrustedProxies::default()).supplied_certificates(from_terminator);
    let routes: Router<Stacked<Sessionless, (), Supplied>> =
        Router::new().route("/", get(|| async { "through" }));
    let app = AuthStack::new((), edge)
        .edge(routes)
        .gate(gate_fn(reads_the_chain))
        .serve()
        .into_test_router(TERMINATOR.parse().unwrap());
    assert_eq!(
        send(app.clone(), "/", None, Some("leaf")).await,
        (StatusCode::OK, "through".to_owned())
    );
    assert_eq!(send(app, "/", None, None).await.0, StatusCode::UNAUTHORIZED);
}

/// A certificate step is handed the chain the request presented, and a
/// request that presented none, or an empty one, passes the step without a
/// call: it resolves no workload and is answered 401.
#[tokio::test]
async fn a_certificate_step_is_handed_the_chain_the_request_presented_and_no_other() {
    let chains = Arc::new(Mutex::new(Vec::new()));
    let seen = chains.clone();
    let billing = CliResolver::builder()
        .trust_domain(TrustDomain::new("example.org").expect("a trust domain"))
        .service_name("billing")
        .tenant_id(TenantId::from_bytes([7u8; 16]))
        .tenant_slug("acme")
        .build()
        .expect("a workload");
    let steps = WorkloadSteps::with_certificates(
        move |_: &Presented<'_>, chain: &[CertificateDer<'static>]| {
            let shown: Vec<Vec<u8>> = chain.iter().map(|c| c.as_ref().to_vec()).collect();
            seen.lock().unwrap().push(shown);
            Some(MockResolver::new(Principal::Workload(
                billing.workload().clone(),
            )))
        },
    );
    let edge = Edge::new(TrustedProxies::default()).supplied_certificates(from_terminator);
    let stack = AuthStack::new((), edge);
    let routes: Router<Stacked<level::Workload, (), Supplied>> = Router::new().route(
        "/",
        get(|workload: AuthWorkloadPrincipal| async move { workload.tenant_slug.clone() }),
    );
    let routes = stack.workloads(steps, routes);
    let app = stack
        .edge(routes)
        .serve()
        .into_test_router(TERMINATOR.parse().unwrap());

    assert_eq!(
        send(app.clone(), "/", None, Some("leaf")).await,
        (StatusCode::OK, "acme".to_owned())
    );
    assert_eq!(*chains.lock().unwrap(), [vec![b"leaf".to_vec()]]);
    for cert in [None, Some("empty")] {
        assert_eq!(
            send(app.clone(), "/", None, cert).await.0,
            StatusCode::UNAUTHORIZED,
            "{cert:?}"
        );
    }
    assert_eq!(chains.lock().unwrap().len(), 1, "no chain, no call");
}
