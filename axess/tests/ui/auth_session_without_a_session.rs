// A sessionless router stands under the edge alone: no session layer is
// outside it, so a handler that takes `AuthSession` is no handler of it.
use axess::{AuthSession, Sessionless, Stacked};
use axum::Router;
use axum::routing::get;

async fn whoami(session: AuthSession) -> &'static str {
    if session.is_authenticated().await { "user" } else { "guest" }
}

fn main() {
    let _ = Router::<Stacked<Sessionless>>::new().route("/", get(whoami));
}
