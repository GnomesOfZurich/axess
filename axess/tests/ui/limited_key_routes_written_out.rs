// The key routes with a limiter in front of them are made by
// `KeyRoutes::gate` alone: a value written out by hand does not compile.
use axess::stack::LimitedKeyRoutes;
use axess::{Edge, Guarded};
use axum::Router;

fn main() {
    let _ = LimitedKeyRoutes::<Guarded, (), Edge> {
        router: Router::new(),
    };
}
