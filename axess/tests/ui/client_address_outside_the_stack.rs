// `ClientAddress` reads what the edge resolved, so a handler takes it only
// under a router of the stack's state. Under `Router<()>` nothing is outside
// it, and the handler is no handler of that router.
use axess::client_address::ClientAddress;
use axum::Router;
use axum::routing::get;

async fn address(address: ClientAddress) -> String {
    address.ip().to_string()
}

fn main() {
    let _ = Router::<()>::new().route("/", get(address));
}
