// The function `device_keys(..)` takes hands the key routes back with a rate
// limiter in front of them: the routes as they came and the routes behind a
// gate that limits nothing do not compile. Key routes with no limit of their
// own are mounted by name, with `device_keys_without_rate_limit`.
use axess::client_address::TrustedProxies;
use axess::device::MemoryDeviceStore;
use axess::device_key::DeviceKeyService;
use axess::{AuthStack, Edge, Guarded, SessionOnly, Stacked, gate_fn};
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

fn keys() -> DeviceKeyService<MemoryDeviceStore> {
    unimplemented!()
}

fn main() {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let guarded: Router<Stacked<Guarded>> = Router::new();
    let session_only: Router<Stacked<SessionOnly>> = Router::new();
    let _ = stack.guarded(guarded.clone()).device_keys(keys(), |routes| routes);
    let _ = stack
        .session_without_csrf(session_only)
        .device_keys(keys(), |routes| routes);
    let _ = stack
        .guarded(guarded)
        .device_keys(keys(), |routes| routes.gate(gate_fn(pass)));
}
