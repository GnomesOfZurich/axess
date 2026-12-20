// A stacked router is served only through its edge: `serve()` is the one
// way to something a server runs, so the router itself is not handed to
// `axum::serve` and has no make service.
use axess::{Sessionless, Stacked};
use axum::Router;

async fn run(listener: tokio::net::TcpListener) {
    let routes = Router::<Stacked<Sessionless>>::new();
    let _ = routes.clone().into_make_service();
    let _ = axum::serve(listener, routes).await;
}

fn main() {}
