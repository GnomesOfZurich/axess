// A gate is not a tower layer: it cannot be handed to `.layer(..)` on a
// router, a method router or a handler, where its level would be unknown,
// and the method that turns it into a layer cannot be called from outside
// axess.
use axess::{AuthGate, SessionOnly, Sessionless, Stacked, gate_fn};
use axum::Router;
use axum::extract::Request;
use axum::handler::Handler;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::get;

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

async fn page() -> &'static str {
    "page"
}

fn main() {
    let _ = Router::<Stacked<Sessionless>>::new().layer(gate_fn(pass));
    let _: Router<Stacked<Sessionless>> =
        Router::new().route("/", get(page).layer(gate_fn(pass)));
    let _: Router<Stacked<Sessionless>> =
        Router::new().route("/", get(page.layer(gate_fn(pass))));
    let _ = Router::<Stacked<SessionOnly>>::new().layer(AuthGate::authenticated());
    let _: Router<Stacked<SessionOnly>> =
        Router::new().route("/", get(page).layer(AuthGate::authenticated()));
    let _: Router<Stacked<SessionOnly>> =
        Router::new().route("/", get(page.layer(AuthGate::authenticated())));
    let _ = axess::stack::sealed::Token(());
}
