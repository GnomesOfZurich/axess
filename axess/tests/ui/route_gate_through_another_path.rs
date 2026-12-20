// Inside `route_gate!` the authorization gate is written `require_authz!`,
// `axess::require_authz!` or `::axess::require_authz!`: the macro reads the
// call's template, and a re-export under another path does not match.
use axess::authz::AuthzGates;
use axess::{SessionOnly, Stacked};
use axum::Router;
use axum::routing::get;

mod my_crate {
    pub use axess::require_authz;
}

async fn page() -> &'static str {
    "page"
}

fn wire(gates: AuthzGates) {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    let _ = axess::route_gate!(routes, "/docs/{id}",
        get(page) => my_crate::require_authz!(gates, "A", "Doc:{id}"),
    );
}

fn main() {}
