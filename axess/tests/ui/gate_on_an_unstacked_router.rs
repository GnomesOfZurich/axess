// A gate is attached to a router whose state says the level it stands at.
// A `Router<()>` says nothing, so it has no `.gate(..)`.
use axess::prelude::*;
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

fn main() {
    let _ = Router::<()>::new().gate(axess::gate_fn(pass));
}
