// A gate in the edge slot stands outside the request id and the trace
// context, so it is typed by the bare edge, which carries neither.
use axess::client_address::TrustedProxies;
use axess::request_id::{AssignedRequestId, RequestIdConfig};
use axess::{AuthStack, Edge, gate_fn};
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

async fn reads_the_id(_: AssignedRequestId, request: Request, next: Next) -> Response {
    next.run(request).await
}

fn main() {
    let edge = Edge::new(TrustedProxies::default()).request_ids(RequestIdConfig::default());
    let stack = AuthStack::new((), edge);
    let _ = stack.edge(Router::new()).gate(gate_fn(reads_the_id)).serve();
}
