// A device is resolved by the session layer, from the context it builds for
// the request: a handler holds the request's head and no such context, so it
// cannot call a resolver on the request itself. It reads the device the
// session layer resolved from the session.
use axess::device::{DeviceResolver, NoopDeviceResolver};
use axum::body::Body;
use axum::http::Request;

async fn handler(request: Request<Body>) {
    let (parts, _) = request.into_parts();
    let _ = NoopDeviceResolver.resolve(&parts).await;
}

fn main() {
    let _ = handler;
}
