// axum's own middleware runs under no state of the stack's, so a function
// that takes `AuthSession` is no middleware of `from_fn` or
// `from_fn_with_state`, and the extractor cannot be called with `()` for a
// state.
use axess::AuthSession;
use axum::Router;
use axum::extract::{FromRequestParts, Request};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::Response;

async fn signed_in(session: AuthSession, request: Request, next: Next) -> Response {
    drop(session);
    next.run(request).await
}

async fn read(mut parts: axum::http::request::Parts) {
    let _ = AuthSession::from_request_parts(&mut parts, &()).await;
}

fn main() {
    let _: Router = Router::new().layer(from_fn(signed_in));
    let _: Router = Router::new().layer(from_fn_with_state((), signed_in));
    let _ = read;
}
