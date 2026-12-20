// The edge's values are extractors, not values of the request's
// extensions: none of them is `Sync`, so a read of one from the map, an
// insert, and axum's `Extension<T>` in either form, each form in a handler
// of its own, do not compile.
use axess::client_address::ClientAddress;
use axess::request_id::AssignedRequestId;
use axess::trace_context::Traceparent;
use axum::Extension;
use axum::http::Request;

fn reads(request: &mut Request<()>, address: ClientAddress, id: AssignedRequestId, trace: Traceparent) {
    let _ = request.extensions().get::<ClientAddress>();
    let _ = request.extensions().get::<AssignedRequestId>();
    let _ = request.extensions().get::<Traceparent>();
    request.extensions_mut().insert(address);
    request.extensions_mut().insert(id);
    request.extensions_mut().insert(trace);
}

async fn client_address(Extension(_): Extension<ClientAddress>) {}

async fn maybe_client_address(_: Option<Extension<ClientAddress>>) {}

async fn request_id(Extension(_): Extension<AssignedRequestId>) {}

async fn maybe_request_id(_: Option<Extension<AssignedRequestId>>) {}

async fn traceparent(Extension(_): Extension<Traceparent>) {}

async fn maybe_traceparent(_: Option<Extension<Traceparent>>) {}

fn main() {
    let _: axum::routing::MethodRouter<()> = axum::routing::get(client_address);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(maybe_client_address);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(request_id);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(maybe_request_id);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(traceparent);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(maybe_traceparent);
}
