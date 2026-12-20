// A gate on one method's handler takes its level from the router the
// handler goes into; a handler of a `Router<()>` has none.
use axess::prelude::*;
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::get;

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

async fn page() -> &'static str {
    "page"
}

fn main() {
    let _ = Router::<()>::new().route("/", get(page.gate(axess::gate_fn(pass))));
}
