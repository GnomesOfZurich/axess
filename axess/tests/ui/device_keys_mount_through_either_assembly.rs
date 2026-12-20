// The key routes mount through either session assembly, with a rate limiter
// in front of them or with no limit by name, under sessions with a device
// resolver, whose slot gates cover them whichever was added first; an
// assembly beside the one that mounts them holds its sessions to the same
// keys by name, without the routes; an assembly that mounts no keys takes
// sessions with or without a resolver.
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::device::{MemoryDeviceStore, NoopDeviceResolver};
use axess::device_key::DeviceKeyService;
use axess::{
    AuthStack, Edge, Guarded, MemorySessionStore, RateLimiter, SessionOnly, SessionPrincipals,
    Sessionless, StackError, Stacked, gate_fn,
};
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

type Assembled = Result<Router<Stacked<Sessionless>>, StackError>;

fn assemble(
    sessions: axess::Sessions<MemorySessionStore>,
    keys: DeviceKeyService<MemoryDeviceStore>,
    csrf: CsrfConfig,
    limiter: RateLimiter<axess::limit_key::ClientAddress>,
) -> [Assembled; 6] {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let guarded = || Router::<Stacked<Guarded>>::new();
    let session_only = || Router::<Stacked<SessionOnly>>::new();
    [
        stack
            .guarded(guarded())
            .device_keys(keys.clone(), |routes| routes.gate(limiter))
            .csrf(csrf.clone())
            .gate(gate_fn(pass))
            .sessions(
                sessions.clone().with_device_resolver(NoopDeviceResolver),
                SessionPrincipals::session(),
            ),
        stack
            .session_without_csrf(session_only())
            .gate(gate_fn(pass))
            .device_keys_without_rate_limit(keys.clone())
            .sessions(
                sessions.clone().with_device_resolver(NoopDeviceResolver),
                SessionPrincipals::session(),
            ),
        stack
            .guarded(guarded())
            .device_keys_without_routes(keys.clone())
            .csrf(csrf.clone())
            .sessions(
                sessions.clone().with_device_resolver(NoopDeviceResolver),
                SessionPrincipals::session(),
            ),
        stack
            .session_without_csrf(session_only())
            .device_keys_without_routes(keys)
            .sessions(
                sessions.clone().with_device_resolver(NoopDeviceResolver),
                SessionPrincipals::session(),
            ),
        stack
            .guarded(guarded())
            .csrf(csrf)
            .sessions(sessions.clone(), SessionPrincipals::session()),
        stack.session_without_csrf(session_only()).sessions(
            sessions.with_device_resolver(NoopDeviceResolver),
            SessionPrincipals::session(),
        ),
    ]
}

fn main() {
    let _ = assemble;
}
