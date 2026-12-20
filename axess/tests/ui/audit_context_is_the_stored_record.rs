// `AuditContext` is the stored record, and a request's audit is the
// `RequestAudit` its extractor builds: the service derives a request's
// handle from a `RequestAudit` alone, a handler cannot take an
// `AuditContext` as an argument, and the event builder stamps a request's
// record with `with_request_audit` and replays a stored one by name. A flow
// that attributes no client says so with `without_client()`.
use axess::authn::{
    AuditContext, AuthEventBuilder, AuthEventType, AuthnService, FactorStore, IdentityStore,
};
use axess::{Sessionless, Stacked};
use axum::Router;
use axum::routing::get;

fn derive<I, F>(service: &AuthnService<I, F>)
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    let _ = service.with_audit_context(AuditContext::default());
}

fn stamp(context: &AuditContext) {
    let _ = AuthEventBuilder::success(AuthEventType::Authenticated).with_audit_context(context);
}

async fn audited(audit: AuditContext) -> String {
    format!("{:?}", audit.ip_address)
}

fn main() {
    let _ = Router::<Stacked<Sessionless>>::new().route("/a", get(audited));
}
