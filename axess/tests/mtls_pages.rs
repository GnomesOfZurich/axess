//! The code of the mTLS pages, compiled: *Behind an mTLS terminator*
//! (`docs/production/mtls.md`) and *Inbound: mTLS-SVID*
//! (`docs/workload-identity/mtls-svid.md`). Each function mirrors a block
//! of a page, with the page's placeholders (`parse_terminator_header`,
//! `issued_by_org_ca`) given bodies of their own.

#![cfg(feature = "mtls")]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axess::client_address::TrustedProxies;
use axess::federation::mtls::{CertificateDer, MtlsResolver, PeerCertificates};
use axess::prelude::*;
use axess::{AuthStack, Edge, Sessionless, Stacked, gate_fn};
use axess_identity::{PrincipalResolver, TenantId, TrustDomain};
use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;

const TERMINATOR: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

fn parse_terminator_header(value: &HeaderValue) -> Option<Vec<CertificateDer<'static>>> {
    Some(vec![CertificateDer::from(value.as_bytes().to_vec())])
}

/// *Behind an mTLS terminator*, "Where the certificate comes from".
fn from_terminator(headers: &HeaderMap, peer: &SocketAddr) -> Option<Vec<CertificateDer<'static>>> {
    if peer.ip() != TERMINATOR {
        return None;
    }
    parse_terminator_header(headers.get("x-ssl-client-cert")?)
}

fn issued_by_org_ca(leaf: &CertificateDer<'static>) -> bool {
    !leaf.as_ref().is_empty()
}

/// *Behind an mTLS terminator*, "The gate".
async fn require_org_certificate(
    certificates: Option<PeerCertificates>,
    req: Request,
    next: Next,
) -> Response {
    let Some(certificates) = certificates else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let chain = certificates.chain();
    if !issued_by_org_ca(&chain[0]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(req).await
}

type Supplied = Edge<SocketAddr, (), (), axess::stack::Certificates>;

fn terminator_page_stack() -> axess::Served<SocketAddr> {
    let proxies = TrustedProxies::new([TERMINATOR]);
    let edge = Edge::new(proxies).supplied_certificates(from_terminator);
    let login_routes: Router<Stacked<Sessionless, (), Supplied>> =
        Router::new().route("/login", get(|| async { "login" }));
    let login_routes = login_routes.gate(gate_fn(require_org_certificate));
    let stack = AuthStack::new((), edge);
    stack.edge(login_routes).serve()
}

#[test]
fn the_terminator_page_composes() {
    let _ = terminator_page_stack();
}

/// The page's gate answers its own 403 to a request that presented no
/// certificate, as the gate it replaces did, and lets a certificate it
/// accepts through.
#[cfg(feature = "testing")]
#[tokio::test]
async fn the_terminator_page_s_gate_refuses_a_request_without_a_certificate_with_403() {
    use axum::body::Body;
    use tower::ServiceExt;

    let app = terminator_page_stack().into_test_router(SocketAddr::new(TERMINATOR, 443));
    let send = |certificate: Option<&'static str>| {
        let app = app.clone();
        async move {
            let mut request = Request::builder().uri("/login");
            if let Some(value) = certificate {
                request = request.header("x-ssl-client-cert", value);
            }
            let request = request.body(Body::empty()).expect("a request");
            app.oneshot(request).await.expect("an answer").status()
        }
    };
    assert_eq!(send(None).await, StatusCode::FORBIDDEN);
    assert_eq!(send(Some("leaf")).await, StatusCode::OK);
}

/// *Inbound: mTLS-SVID*, the edge and the resolver over a handler's chain.
async fn resolve(certificates: PeerCertificates) -> StatusCode {
    let tenants: HashMap<String, TenantId> = HashMap::new();
    let Ok(trust_domain) = TrustDomain::new("prod.example.com") else {
        return StatusCode::INTERNAL_SERVER_ERROR;
    };
    let Ok(resolver) =
        MtlsResolver::from_chain(&certificates.chain(), trust_domain, move |slug: &str| {
            tenants.get(slug).copied()
        })
    else {
        return StatusCode::UNAUTHORIZED;
    };
    match resolver.resolve().await {
        Ok(_) => StatusCode::OK,
        Err(_) => StatusCode::UNAUTHORIZED,
    }
}

fn extract_cert_from_terminator(value: &HeaderValue) -> Option<Vec<CertificateDer<'static>>> {
    parse_terminator_header(value)
}

fn svid_from_terminator(
    headers: &HeaderMap,
    peer: &SocketAddr,
) -> Option<Vec<CertificateDer<'static>>> {
    if peer.ip() != TERMINATOR {
        return None;
    }
    extract_cert_from_terminator(headers.get("x-forwarded-client-cert")?)
}

#[test]
fn the_svid_page_composes() {
    let edge =
        Edge::new(TrustedProxies::new([TERMINATOR])).supplied_certificates(svid_from_terminator);
    let routes: Router<Stacked<Sessionless, (), Supplied>> = Router::new().route("/", get(resolve));
    let _ = AuthStack::new((), edge).edge(routes).serve();
}
