// A sealed level's caller is read under its own level alone: the service
// caller under the service-secret check, the bearer workload under the
// bearer check; and the workload level, whose steps hold no session step,
// has no person to read.
use axess::bearer::BearerWorkload;
use axess::service_secret::ServiceSecretCaller;
use axess::{Guarded, Sessionless, Stacked, level};
use axess_core::principal::AuthHumanPrincipal;
use axum::Router;
use axum::routing::get;

async fn caller(_: ServiceSecretCaller) {}

async fn bearer(_: BearerWorkload) {}

async fn maybe_bearer(_: Option<BearerWorkload>) {}

async fn person(_: AuthHumanPrincipal) {}

fn main() {
    let _ = Router::<Stacked<Sessionless>>::new().route("/", get(caller));
    let _ = Router::<Stacked<Guarded>>::new().route("/", get(caller));
    let _ = Router::<Stacked<level::Bearer>>::new().route("/", get(caller));
    let _ = Router::<Stacked<Sessionless>>::new().route("/", get(bearer));
    let _ = Router::<Stacked<level::ServiceSecret>>::new().route("/", get(bearer));
    let _ = Router::<Stacked<level::Workload>>::new().route("/", get(maybe_bearer));
    let _ = Router::<Stacked<level::Workload>>::new().route("/", get(person));
}
