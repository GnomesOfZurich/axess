// The certificate chain is an extractor, not a value of the request's
// extensions: `PeerCertificates` is not `Sync`, so a read of it from the
// map, an insert, and axum's `Extension<T>` in either form do not compile.
use axess::federation::mtls::PeerCertificates;
use axum::Extension;
use axum::http::Request;

fn reads(request: &mut Request<()>, certificates: PeerCertificates) {
    let _ = request.extensions().get::<PeerCertificates>();
    request.extensions_mut().insert(certificates);
}

async fn taken(Extension(_): Extension<PeerCertificates>) {}

async fn optional(_: Option<Extension<PeerCertificates>>) {}

fn main() {
    let _: axum::routing::MethodRouter<()> = axum::routing::get(taken);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(optional);
}
