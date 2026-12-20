// A gate whose resource id is a path placeholder reads a parameter of the
// route it wraps, so it attaches only where that route's path is checked:
// `.gate(..)` and `.gate_routes(..)` on a router, which wrap routes they do
// not see and the fallback, and `.gate(..)` on a method router, which can
// be routed on any path, refuse it.
use axess::authz::AuthzGates;
use axess::prelude::*;
use axess::{SessionOnly, Stacked, require_authz};
use axum::Router;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn wire(gates: AuthzGates) {
    let _: Router<Stacked<SessionOnly>> = Router::new()
        .route("/doc/{id}", get(page))
        .gate(require_authz!(gates, "A", "Doc:{id}"));
    let _: Router<Stacked<SessionOnly>> = Router::new()
        .route("/doc/{id}", get(page))
        .gate_routes(require_authz!(gates, "A", "Doc:{id}"));
    let _: Router<Stacked<SessionOnly>> = Router::new().route(
        "/doc/{id}",
        get(page).gate(require_authz!(gates, "A", "Doc:{id}")),
    );
}

fn main() {}
