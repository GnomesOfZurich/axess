// The assemblies' slots wrap every route of their router and its fallback,
// so a gate whose resource id is a path placeholder does not attach there:
// not in the guarded slot, the session-only slot or the edge slot.
use axess::authz::AuthzGates;
use axess::client_address::TrustedProxies;
use axess::csrf::CsrfConfig;
use axess::{AuthStack, Edge, Guarded, SessionOnly, Sessionless, Stacked, require_authz};
use axum::Router;

fn wire(gates: AuthzGates) {
    let stack = AuthStack::new((), Edge::new(TrustedProxies::default()));
    let guarded: Router<Stacked<Guarded>> = Router::new();
    let _ = stack
        .guarded(guarded)
        .csrf(CsrfConfig::new([7u8; 32]))
        .gate(require_authz!(gates, "A", "Doc:{id}"));
    let session_only: Router<Stacked<SessionOnly>> = Router::new();
    let _ = stack
        .session_without_csrf(session_only)
        .gate(require_authz!(gates, "A", "Doc:{id}"));
    let sessionless: Router<Stacked<Sessionless>> = Router::new();
    let _ = stack
        .edge(sessionless)
        .gate(require_authz!(gates, "A", "Doc:{id}"));
}

fn main() {}
