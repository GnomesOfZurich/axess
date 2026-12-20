// The CSRF token and its issuer are extractors, not values of the
// request's extensions: neither is `Sync`, so a read of one from the map,
// an insert, and axum's `Extension<T>` in either form, each form in a
// handler of its own, do not compile.
use axess::csrf::{CsrfFormToken, CsrfTokenIssuer};
use axum::Extension;
use axum::http::Request;

fn reads(request: &mut Request<()>, token: CsrfFormToken, issuer: CsrfTokenIssuer) {
    let _ = request.extensions().get::<CsrfFormToken>();
    let _ = request.extensions().get::<CsrfTokenIssuer>();
    request.extensions_mut().insert(token);
    request.extensions_mut().insert(issuer);
}

async fn form_token(Extension(_): Extension<CsrfFormToken>) {}

async fn maybe_form_token(_: Option<Extension<CsrfFormToken>>) {}

async fn token_issuer(Extension(_): Extension<CsrfTokenIssuer>) {}

async fn maybe_token_issuer(_: Option<Extension<CsrfTokenIssuer>>) {}

fn main() {
    let _: axum::routing::MethodRouter<()> = axum::routing::get(form_token);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(maybe_form_token);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(token_issuer);
    let _: axum::routing::MethodRouter<()> = axum::routing::get(maybe_token_issuer);
}
