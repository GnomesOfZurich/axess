// `AuthSession` reads the session the stack's session layer loaded, so a
// handler takes it only under a router of a level inside the session.
// Under `Router<()>` nothing is outside it, and the handler is no handler
// of that router.
use axess::AuthSession;
use axum::Router;
use axum::routing::get;

async fn whoami(session: AuthSession) -> &'static str {
    if session.is_authenticated().await { "user" } else { "guest" }
}

fn main() {
    let _ = Router::<()>::new().route("/", get(whoami));
}
