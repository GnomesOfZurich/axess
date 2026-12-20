// A gate axess decides on the session reads the session, so it attaches
// only at a level inside the session: not to a sessionless router, and not
// in the edge slot.
use axess::client_address::TrustedProxies;
use axess::prelude::*;
use axess::{AuthGate, AuthStack, Edge, Sessionless, Stacked};
use axum::Router;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn main() {
    let _: Router<Stacked<Sessionless>> = Router::new()
        .route("/", get(page))
        .gate(AuthGate::authenticated());
    let routes: Router<Stacked<Sessionless>> = Router::new();
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default()))
        .edge(routes)
        .gate(AuthGate::partial());
}
