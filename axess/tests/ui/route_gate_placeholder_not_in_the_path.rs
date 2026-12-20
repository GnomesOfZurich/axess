// `route_gate!` checks each arm's placeholder against the route's path: a
// placeholder the path names otherwise, or not at all, would make the gate
// refuse every request on the route, and does not compile.
use axess::authz::AuthzGates;
use axess::{SessionOnly, Stacked, require_authz};
use axum::Router;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn wire(gates: AuthzGates) {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    let _ = axess::route_gate!(routes, "/docs/{doc}",
        get(page) => require_authz!(gates, "A", "Doc:{id}"),
    );
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    let _ = axess::route_gate!(routes, "/docs",
        get(page) => require_authz!(gates, "A", "Doc:{id}"),
    );
}

fn main() {}
