// A guarded assembly takes its CSRF step first: neither its sessions nor a
// gate in its slot can come before `csrf(..)`.
use axess::client_address::TrustedProxies;
use axess::{AuthStack, Edge, Guarded, MemorySessionStore, Stacked, gate_fn};
use axum::Router;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

fn sessions() -> axess::Sessions<MemorySessionStore> {
    unimplemented!()
}

fn main() {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let routes: Router<Stacked<Guarded>> = Router::new();
    let _ = stack.guarded(routes.clone()).sessions(sessions(), axess::SessionPrincipals::session());
    let _ = stack.guarded(routes).gate(gate_fn(pass));
}
