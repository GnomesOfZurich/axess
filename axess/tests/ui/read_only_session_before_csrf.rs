// A gate in the guarded slot runs before CSRF has checked a cross-site
// write, so it reads the session through `ReadOnlySession`: a slot gate
// that takes `AuthSession` does not attach, `ReadOnlySession` has no
// writes, and the validator's `enforce`, which ends a session, takes the
// writable session.
use axess::authn::{SessionUnverified, SessionValidator};
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::{AuthSession, AuthStack, Edge, Guarded, ReadOnlySession, Stacked, gate_fn};
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

async fn writes(session: AuthSession, request: Request, next: Next) -> Response {
    drop(session);
    next.run(request).await
}

async fn clears(session: ReadOnlySession) {
    session.clear().await;
}

async fn enforces(v: &SessionValidator, s: ReadOnlySession) -> Result<bool, SessionUnverified> {
    v.enforce(&s).await
}

fn main() {
    let routes: Router<Stacked<Guarded>> = Router::new();
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default()))
        .guarded(routes)
        .csrf(CsrfConfig::new([7u8; 32]))
        .gate(gate_fn(writes));
    let _ = (clears, enforces);
}
