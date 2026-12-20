// An arm of `route_gate!` names its authorization gate as the macro call
// itself, whose template the macro reads: a variable holding a gate does
// not match.
use axess::{AuthGate, SessionOnly, Stacked};
use axum::Router;
use axum::routing::get;

async fn page() -> &'static str {
    "page"
}

fn wire(gate: AuthGate<true>) {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    let _ = axess::route_gate!(routes, "/docs/{id}", get(page) => gate);
}

fn main() {}
