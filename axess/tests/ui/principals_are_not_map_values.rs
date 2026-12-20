// The principal chain is gone: a session assembly takes
// `SessionPrincipals` by value. Neither it nor `WorkloadSteps` is `Clone`,
// so neither goes into the request's extensions, by layer or by hand.
use axess::testing::MockResolver;
use axess::{Presented, SessionPrincipals, WorkloadSteps};
use axum::Extension;
use axum::Router;
use axum::http::Request;

fn steps(_: &Presented<'_>) -> Option<MockResolver> {
    None
}

fn main() {
    let _: Option<axess_core::principal::PrincipalResolverChain> = None;
    let _: Router = Router::new().layer(Extension(SessionPrincipals::session()));
    let _: Router = Router::new().layer(Extension(WorkloadSteps::new(steps)));
    let mut request = Request::new(());
    request.extensions_mut().insert(SessionPrincipals::session());
}
