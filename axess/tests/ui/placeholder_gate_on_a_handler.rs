// A gate on one method's handler cannot see its route's path, so a gate
// whose resource id is a path placeholder does not attach there: it goes
// through `route_gate!`. Nor does any gate attach to a handler of a
// `Router<()>`, whose state says no level.
use axess::authz::AuthzGates;
use axess::prelude::*;
use axess::{AuthGate, SessionOnly, Stacked, require_authz};
use axum::Router;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn wire(gates: AuthzGates) {
    let _: Router<Stacked<SessionOnly>> = Router::new().route(
        "/doc/{id}",
        get(page.gate(require_authz!(gates, "A", "Doc:{id}"))),
    );
    let _ = Router::<()>::new().route("/", get(page.gate(AuthGate::authenticated())));
}

fn main() {}
