// The callers the sealed levels prove are extractors, not values of the
// request's extensions: neither is `Sync`, so a read of one from the map,
// an insert, and axum's `Extension<T>` in either form, each form in a
// handler of its own, do not compile.
use axess::bearer::BearerWorkload;
use axess::service_secret::ServiceSecretCaller;
use axum::Extension;
use axum::http::Request;

fn reads(request: &mut Request<()>, caller: ServiceSecretCaller, workload: BearerWorkload) {
    let _ = request.extensions().get::<ServiceSecretCaller>();
    let _ = request.extensions().get::<BearerWorkload>();
    request.extensions_mut().insert(caller);
    request.extensions_mut().insert(workload);
}

async fn service_caller(Extension(_): Extension<ServiceSecretCaller>) {}

async fn maybe_service_caller(_: Option<Extension<ServiceSecretCaller>>) {}

async fn bearer_workload(Extension(_): Extension<BearerWorkload>) {}

async fn maybe_bearer_workload(_: Option<Extension<BearerWorkload>>) {}

fn main() {
    let _: axum::routing::MethodRouter<()> = axum::routing::get(service_caller);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(maybe_service_caller);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(bearer_workload);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(maybe_bearer_workload);
}
