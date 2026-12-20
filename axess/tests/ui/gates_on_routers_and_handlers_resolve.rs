// With the prelude in scope, `.gate(..)` on a method router is
// `MethodGates::gate` and on one method's handler `HandlerGates::gate`, so
// one line can gate both, with a gate function or a gate axess decides on
// the session; and a handler already behind a tower layer can still be
// gated.
#![deny(unused_imports)]

use axess::prelude::*;
use axess::{AuthGate, SessionOnly, Sessionless, Stacked, gate_fn};
use axum::Router;
use axum::extract::Request;
use axum::handler::Handler;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};

async fn pass(request: Request, next: Next) -> Response {
    next.run(request).await
}

async fn page() -> &'static str {
    "page"
}

fn main() {
    let _: Router<Stacked<Sessionless>> = Router::new()
        .route("/", get(page).gate(gate_fn(pass)).post(page.gate(gate_fn(pass))))
        .route(
            "/limited",
            post(
                page.layer(tower::util::MapRequestLayer::new(|request: Request| request))
                    .gate(gate_fn(pass)),
            ),
        )
        .gate(gate_fn(pass));
    let _: Router<Stacked<SessionOnly>> = Router::new()
        .route(
            "/",
            get(page)
                .gate(AuthGate::authenticated())
                .post(page.gate(AuthGate::partial().redirect_to("/login", "next"))),
        )
        .gate_routes(AuthGate::authenticated());
}
