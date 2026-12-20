// A workload step that reads the client certificate chain fits only under
// an edge with a certificate source: under one with none, neither a session
// assembly nor the workload level takes it.
use axess::client_address::TrustedProxies;
use axess::federation::mtls::CertificateDer;
use axess::testing::MockResolver;
use axess::{AuthStack, Edge, MemorySessionStore, Presented, SessionOnly, SessionPrincipals, Stacked, WorkloadSteps, level};
use axum::Router;

fn from_chain(_: &Presented<'_>, _: &[CertificateDer<'static>]) -> Option<MockResolver> {
    None
}

fn from_headers(_: &Presented<'_>) -> Option<MockResolver> {
    None
}

fn sessions() -> axess::Sessions<MemorySessionStore> {
    unimplemented!()
}

fn main() {
    let routes: Router<Stacked<SessionOnly>> = Router::new();
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default()))
        .session_without_csrf(routes)
        .sessions(
            sessions(),
            SessionPrincipals::session_and(WorkloadSteps::with_certificates(from_chain)),
        );
    let workloads: Router<Stacked<level::Workload>> = Router::new();
    let _ = AuthStack::new((), Edge::new(TrustedProxies::default())).workloads(
        WorkloadSteps::new(from_headers).and_certificates(from_chain),
        workloads,
    );
}
