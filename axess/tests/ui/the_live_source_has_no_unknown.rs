// A served request always has an address, so the live source has no
// unknown, and the walk that answered an `Option` address under a name of
// the removed type is `resolve`.
use axess::client_address::{Source, TrustedProxies};

fn main() {
    let _ = Source::Unknown;
    let _ = TrustedProxies::default().client_ip(&axum::http::HeaderMap::new(), None);
}
