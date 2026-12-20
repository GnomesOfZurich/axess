// A reader of the client certificate chain compiles only under an edge
// with a certificate source, and the edge has one source at most: the peer
// type's own chain needs a peer that carries one.
use std::net::IpAddr;
use std::sync::Arc;

use axess::client_address::TrustedProxies;
use axess::federation::mtls::{CertificateDer, CertifiedPeer, PeerCertificates};
use axess::{Edge, IpPeer, Peer, Sessionless, Stacked};
use axum::Router;
use axum::routing::get;

#[derive(Clone)]
struct TlsPeer;

impl Peer for TlsPeer {
    fn ip(&self) -> Option<IpAddr> {
        None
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

async fn chain(certificates: PeerCertificates) -> String {
    certificates.chain().len().to_string()
}

async fn maybe_chain(certificates: Option<PeerCertificates>) -> String {
    certificates.map(|c| c.chain().len()).unwrap_or(0).to_string()
}

fn main() {
    let _: Router<Stacked<Sessionless>> = Router::new()
        .route("/", get(chain))
        .route("/maybe", get(maybe_chain));
    let _ = Edge::new(TrustedProxies::default()).peer_certificates();
    let _ = Edge::with_peer::<TlsPeer>(TrustedProxies::default())
        .peer_certificates()
        .supplied_certificates(|_, _| None);
}
