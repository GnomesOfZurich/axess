// The names the session assembly replaces are gone: the session layer is
// `Sessions`, which a session assembly applies; the CSRF layer is the
// guarded assembly's `csrf(..)` step; and the token and its issuer are the
// extractors `CsrfFormToken` and `CsrfTokenIssuer`. A read of the old
// token from the extension map does not compile either.
use axum::http::Request;

fn read(request: &Request<()>) {
    let _ = request.extensions().get::<axess::csrf::CsrfToken>();
}

fn main() {
    let _: Option<axess::SessionLayer<axess::MemorySessionStore>> = None;
    let _: Option<axess::csrf::CsrfLayer> = None;
    let _: Option<axess::csrf::CsrfIssuer> = None;
    let _ = read;
}
