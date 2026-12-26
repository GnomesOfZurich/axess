//! The CSRF token of the pages that show a form to somebody not signed in.

use crate::web::html_escape;
use axess::AuthSession;
use axess::csrf::{CsrfFormToken, CsrfTokenIssuer};
use axum::{
    extract::FromRequestParts,
    http::{StatusCode, request::Parts},
    response::{Html, IntoResponse, Response},
};

/// The token for the form of a page a guest may open: the login, the signup,
/// the password reset.
///
/// A session bound to a device key is served only with the key's proof. A
/// request without it runs as a guest, and the session is still there. The
/// form's token belongs to that guest, so taking one stores the guest, and
/// its cookie takes the place of the bound session's: the user is signed
/// out. No token is taken for such a request, and it is answered with a page
/// that asks to try again: whatever its browser said about it, since a
/// browser gives no reason for a request another site started.
///
/// That page links to the login form with `?again`, for a browser that never
/// can prove the key: from there on it has a session of its own, and every
/// form is shown. `?again` counts only for a request the browser says comes
/// from this site or was typed: the link on another site would sign the user
/// out.
pub struct GuestFormToken(pub CsrfFormToken);

impl<S> FromRequestParts<S> for GuestFormToken
where
    S: Send + Sync,
    AuthSession: FromRequestParts<S>,
    CsrfTokenIssuer: FromRequestParts<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let session = AuthSession::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        if let Some(missing) = session.missing_key_proof().await
            && !asked_again(parts)
        {
            let why = match missing.refresh_skipped() {
                Some(_) => "Your browser could not confirm your session just now.",
                None => "This request came without the confirmation your session needs.",
            };
            let page = TRY_AGAIN_HTML
                .replace("__WHY__", why)
                .replace("__RETRY__", &html_escape(&retry_address(parts)));
            return Err((StatusCode::SERVICE_UNAVAILABLE, Html(page)).into_response());
        }
        let issuer = CsrfTokenIssuer::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        Ok(Self(issuer.token().await))
    }
}

/// Whether the person chose to sign in anew. Every browser that holds a device
/// key says where a request comes from.
fn asked_again(parts: &Parts) -> bool {
    let from = parts.headers.get("sec-fetch-site");
    parts.uri.query() == Some("again")
        && from.is_some_and(|from| from == "same-origin" || from == "none")
}

/// Where "try again" leads: the address that was asked for, which a mail's
/// link needs whole. The login page is where the guard of the signed-in
/// routes sends a request, so from there it is the page behind the guard.
fn retry_address(parts: &Parts) -> String {
    match parts.uri.path() {
        "/login" => "/dashboard".to_owned(),
        path => match parts.uri.query() {
            Some(query) => format!("{path}?{query}"),
            None => path.to_owned(),
        },
    }
}

const TRY_AGAIN_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Try again</title></head>
<body>
<h1>Try again in a moment</h1>
<p>__WHY__
<a href="__RETRY__">Try again</a>, or
<a href="/login?again">sign in anew</a>.</p>
</body>
</html>"#;
