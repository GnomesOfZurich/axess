// The chain an adopter middleware inserted is gone: the edge carries it,
// and `PeerCertificates` reads it.
fn main() {
    let _: Option<axess::federation::mtls::PeerCertChain> = None;
}
