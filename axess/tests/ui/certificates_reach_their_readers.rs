// The chain reaches a handler under either source, and a gate in the edge
// slot: the bare edge keeps the certificate source. A handler holds the
// chain across an `.await`.
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axess::client_address::TrustedProxies;
use axess::federation::mtls::{CertificateDer, CertifiedPeer, PeerCertificates};
use axess::prelude::*;
use axess::{AuthStack, Edge, IpPeer, Peer, Sessionless, Stacked, gate_fn};
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::get;

#[derive(Clone)]
struct TlsPeer;

impl Peer for TlsPeer {
    fn ip(&self) -> Option<IpAddr> {
        Some(self.peer_ip())
    }
}

impl IpPeer for TlsPeer {
    fn peer_ip(&self) -> IpAddr {
        IpAddr::from([127, 0, 0, 1])
    }
}

impl CertifiedPeer for TlsPeer {
    fn certificates(&self) -> Option<Arc<[CertificateDer<'static>]>> {
        None
    }
}

async fn held(certificates: PeerCertificates) -> String {
    tokio::task::yield_now().await;
    certificates.chain().len().to_string()
}

async fn in_the_slot(_: PeerCertificates, request: Request, next: Next) -> Response {
    next.run(request).await
}

fn main() {
    let supplied = Edge::new(TrustedProxies::default())
        .supplied_certificates(|_, _: &SocketAddr| None);
    let routes = Router::new().route("/", get(held).gate(gate_fn(in_the_slot)));
    let _ = AuthStack::new((), supplied)
        .edge(routes)
        .gate(gate_fn(in_the_slot))
        .serve();

    let own = Edge::with_peer::<TlsPeer>(TrustedProxies::default()).peer_certificates();
    let routes: Router<Stacked<Sessionless, (), _>> = Router::new().route("/", get(held));
    let _ = AuthStack::new((), own).edge(routes).serve();
}
