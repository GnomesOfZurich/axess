// The request's audit record and its principal are read by the stack: a
// handler takes `RequestAudit` only under a router of the stack's state,
// and `AuthPrincipal` only under the routes of a session assembly, which
// holds the principal steps. Under `Router<()>` neither handler is a
// handler of that router, nor is a principal under a sessionless router.
use axess::authn::RequestAudit;
use axess::{Sessionless, Stacked};
use axess_core::principal::AuthPrincipal;
use axum::Router;
use axum::routing::get;

async fn audited(audit: RequestAudit) -> String {
    format!("{:?}", audit.record().ip_address)
}

async fn who(principal: AuthPrincipal) -> String {
    format!("{:?}", principal.into_inner())
}

fn main() {
    let _ = Router::<()>::new().route("/a", get(audited));
    let _ = Router::<()>::new().route("/p", get(who));
    let _ = Router::<Stacked<Sessionless>>::new().route("/p", get(who));
}
