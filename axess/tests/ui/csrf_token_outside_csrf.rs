// The CSRF token is issued by the guarded assembly's CSRF step, so it is
// read only under `Guarded`: not under routes that opted out of CSRF by
// name, and not under a sessionless router.
use axess::csrf::CsrfFormToken;
use axess::{SessionOnly, Sessionless, Stacked};
use axum::Router;
use axum::routing::get;

async fn form(token: CsrfFormToken) -> String {
    token.into_string()
}

fn main() {
    let _ = Router::<Stacked<SessionOnly>>::new().route("/", get(form));
    let _ = Router::<Stacked<Sessionless>>::new().route("/", get(form));
}
