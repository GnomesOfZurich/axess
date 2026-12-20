// The request id and the trace context are read only under an edge that
// carries them: under one without, the extractor is no extractor of the
// router's state, and its `Option` is not one either, since it would be
// `None` on every request.
use axess::request_id::AssignedRequestId;
use axess::trace_context::Traceparent;
use axess::{Sessionless, Stacked};
use axum::Router;
use axum::routing::get;

async fn id(id: AssignedRequestId) -> String {
    id.to_string()
}

async fn maybe_id(id: Option<AssignedRequestId>) -> String {
    id.map(|id| id.to_string()).unwrap_or_default()
}

async fn trace(trace: Traceparent) -> String {
    trace.trace_id()
}

fn main() {
    let _: Router<Stacked<Sessionless>> = Router::new()
        .route("/id", get(id))
        .route("/maybe", get(maybe_id))
        .route("/trace", get(trace));
}
