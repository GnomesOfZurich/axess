// A handler holds the issuer by value across `.await` and stays `Send`:
// `token` borrows it only for the call, and its future owns what it reads.
use axess::csrf::CsrfTokenIssuer;
use axess::{AuthSession, Guarded, Stacked};
use axum::Router;
use axum::routing::post;

async fn login(session: AuthSession, issuer: CsrfTokenIssuer) -> String {
    session.regenerate().await;
    let token = issuer.token().await;
    session.set_custom("seen", serde_json::json!(true)).await;
    token.into_string()
}

fn main() {
    let _ = Router::<Stacked<Guarded>>::new().route("/login", post(login));
}
