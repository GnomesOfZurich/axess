// A session assembly takes `SessionPrincipals`, which always holds the
// session step: workload steps alone are not the principals of a session
// level, and no constructor leaves the session step out.
use axess::client_address::TrustedProxies;
use axess::testing::MockResolver;
use axess::{AuthStack, Edge, MemorySessionStore, Presented, SessionOnly, SessionPrincipals, Stacked, WorkloadSteps};
use axum::Router;

fn steps(_: &Presented<'_>) -> Option<MockResolver> {
    None
}

fn sessions() -> axess::Sessions<MemorySessionStore> {
    unimplemented!()
}

fn main() {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default()))
        .session_without_csrf(routes)
        .sessions(sessions(), WorkloadSteps::new(steps));
    let _ = SessionPrincipals::new();
    let _ = SessionPrincipals::default();
}
