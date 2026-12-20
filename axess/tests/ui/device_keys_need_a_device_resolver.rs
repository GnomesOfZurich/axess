// A key is registered on, and a session bound to, the device the sessions'
// resolver proves: an assembly that mounts device keys takes only sessions
// with a device resolver, whichever way the key routes are mounted, and so
// does one that holds its sessions to keys whose routes another mounts.
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::device::MemoryDeviceStore;
use axess::device_key::DeviceKeyService;
use axess::{
    AuthStack, Edge, Guarded, MemorySessionStore, RateLimiter, SessionOnly, SessionPrincipals,
    Stacked,
};
use axum::Router;

fn sessions() -> axess::Sessions<MemorySessionStore> {
    unimplemented!()
}

fn keys() -> DeviceKeyService<MemoryDeviceStore> {
    unimplemented!()
}

fn csrf() -> CsrfConfig {
    unimplemented!()
}

fn limiter() -> RateLimiter<axess::limit_key::ClientAddress> {
    unimplemented!()
}

fn main() {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let guarded: Router<Stacked<Guarded>> = Router::new();
    let _ = stack
        .guarded(guarded)
        .device_keys(keys(), |routes| routes.gate(limiter()))
        .csrf(csrf())
        .sessions(sessions(), SessionPrincipals::session());
    let session_only: Router<Stacked<SessionOnly>> = Router::new();
    let _ = stack
        .session_without_csrf(session_only)
        .device_keys_without_rate_limit(keys())
        .sessions(sessions(), SessionPrincipals::session());
    let beside: Router<Stacked<Guarded>> = Router::new();
    let _ = stack
        .guarded(beside)
        .device_keys_without_routes(keys())
        .csrf(csrf())
        .sessions(sessions(), SessionPrincipals::session());
}
