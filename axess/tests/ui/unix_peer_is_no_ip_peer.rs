// An edge over a TCP connect-info type of yours needs an address on every
// peer. A Unix socket's peer has none (its edge is `Edge::unix`), and a
// type that claims to be one must say what its address is.
use std::net::IpAddr;

use axess::client_address::TrustedProxies;
use axess::{Edge, IpPeer, Peer, UnixPeer};

#[derive(Clone)]
struct Listed;

impl Peer for Listed {
    fn ip(&self) -> Option<IpAddr> {
        None
    }
}

impl IpPeer for Listed {}

fn main() {
    let _ = Edge::with_peer::<UnixPeer>(TrustedProxies::default());
}
