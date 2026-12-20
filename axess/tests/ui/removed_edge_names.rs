// The values that moved off the request extensions have new names, so a
// read of an old one does not compile, and the layers are the edge's.

fn main() {
    let _ = axess::client_ip::TrustedProxies::default();
    let _: Option<axess::request_id::RequestId> = None;
    let _: Option<&dyn axess::request_id::RequestIdExt> = None;
    let _ = axess::request_id::RequestIdLayer::default();
    let _: Option<axess::trace_context::TraceContext> = None;
    let _ = axess::trace_context::TraceContextLayer::default();
}
