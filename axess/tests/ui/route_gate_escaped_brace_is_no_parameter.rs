// A doubled brace in a route's path is a literal brace, as the router reads
// it: `/files/{{id}}` routes the text `/files/{id}` and has no parameter.
// A gate whose placeholder is `id` would refuse every request there, so
// `route_gate!` refuses it, as it refuses a path that names no parameter.
use axess::authz::AuthzGates;
use axess::{SessionOnly, Stacked};
use axum::Router;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn wire(gates: AuthzGates) {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    let _ = axess::route_gate!(routes, "/files/{{id}}",
        get(page) => axess::require_authz!(gates, "A", "File:{id}"),
    );
}

fn main() {}
