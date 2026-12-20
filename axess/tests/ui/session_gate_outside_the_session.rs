// A gate is typed by the level it is attached at: a gate that takes
// `AuthSession` does not attach to a sessionless router, nor to the edge
// slot, which stands outside every session.
use axess::prelude::*;
use axess::{AuthSession, AuthStack, Edge, Sessionless, Stacked, gate_fn};
use axess::client_address::TrustedProxies;
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

async fn signed_in(session: AuthSession, request: Request, next: Next) -> Response {
    drop(session);
    next.run(request).await
}

fn main() {
    let routes: Router<Stacked<Sessionless>> = Router::new().gate(gate_fn(signed_in));
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default()))
        .edge(routes)
        .gate(gate_fn(signed_in));
}
