// The gates handle is not a tower layer: a gate holds the handle it was
// built from, so nothing is installed in the request for it to read.
use axess::authz::AuthzGates;
use axess::{SessionOnly, Stacked};
use axum::Router;

fn wire(gates: AuthzGates) {
    let _: Router<Stacked<SessionOnly>> = Router::new().layer(gates);
}

fn main() {}
