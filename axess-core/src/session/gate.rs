//! The login redirect a gate answers a refused request with, when it was
//! built with `redirect_to`: the URL of the login page with the URI the
//! request asked for in a query parameter.

use axum::extract::OriginalUri;
use axum::http::request::Parts;
use axum::http::{self, StatusCode, Uri};
use axum::response::{IntoResponse, Redirect, Response};

/// The answer to a request a gate refused with a redirect: `307 Temporary
/// Redirect` to `login_url`, with `redirect_field` carrying the URI the
/// request whose head is `parts` asked for, as axum's `OriginalUri` reads it
/// ([`url_with_redirect_query`]), or `500 Internal Server Error` with an
/// error line when that URL cannot be built.
pub(crate) fn login_redirect(login_url: &str, redirect_field: &str, parts: &Parts) -> Response {
    let original_uri = parts
        .extensions
        .get::<OriginalUri>()
        .map_or_else(|| parts.uri.clone(), |original| original.0.clone());
    match url_with_redirect_query(login_url, redirect_field, original_uri) {
        Ok(login_url) => Redirect::temporary(&login_url.to_string()).into_response(),
        Err(err) => {
            tracing::error!(err = %err, "Failed to build login redirect URL");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn update_query(uri: &Uri, new_query: String) -> Result<Uri, http::Error> {
    let query = url::form_urlencoded::parse(uri.query().map(|q| q.as_bytes()).unwrap_or_default());
    let updated_query = url::form_urlencoded::Serializer::new(new_query)
        .extend_pairs(query)
        .finish();

    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(format!("{}?{}", uri.path(), updated_query).parse()?);

    Ok(Uri::from_parts(parts)?)
}

/// `url` with `redirect_field` set to `redirect_uri`, unless its query names
/// that parameter already.
///
/// # Errors
///
/// When `url`, or the URL it becomes, is not a valid URI.
pub(crate) fn url_with_redirect_query(
    url: &str,
    redirect_field: &str,
    redirect_uri: Uri,
) -> Result<Uri, http::Error> {
    let uri = url.parse::<Uri>()?;

    // Match the parameter NAME exactly, after percent-decoding: `ref=nextgen`
    // does not carry a `next` parameter, `%6Eext=/x` does.
    if uri.query().is_some_and(|q| {
        url::form_urlencoded::parse(q.as_bytes()).any(|(name, _)| name == redirect_field)
    }) {
        return Ok(uri);
    };

    let redirect_uri_string = redirect_uri.to_string();
    let redirect_uri_encoded: String =
        url::form_urlencoded::byte_serialize(redirect_uri_string.as_bytes()).collect();
    let redirect_query = format!("{redirect_field}={redirect_uri_encoded}");

    update_query(&uri, redirect_query)
}

#[cfg(test)]
mod tests;
