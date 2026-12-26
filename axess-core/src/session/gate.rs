//! The login redirect a gate answers a refused request with, when it was
//! built with `redirect_to`: the URL of the login page with the path and query
//! the request asked for in a query parameter.

use axum::extract::OriginalUri;
use axum::http::Uri;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Redirect, Response};

/// What a browser reads as a slash at the start of a reference.
const SLASHES: [char; 2] = ['/', '\\'];

/// The login page a gate sends a refused request to, and the query parameter
/// that tells it which page was asked for. Read when the gate is built, so a
/// URL no browser can be sent to is refused there and not at each request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LoginPage {
    /// The URL up to its query.
    url: String,
    /// The query parameters of the URL but `param`, each with its `&`.
    kept: String,
    /// The name of the parameter, encoded.
    param: String,
    /// The fragment of the URL with its `#`, or empty.
    fragment: String,
}

impl LoginPage {
    /// The login page at `login_url`, a path (`/login`) or a URL with its
    /// scheme and host, or `None` when it is neither. A `param` the URL names
    /// already gives way to the page a request asked for.
    pub(crate) fn new(login_url: &str, param: &str) -> Option<Self> {
        // `Uri` drops a fragment without a word.
        let (page, fragment) = match login_url.split_once('#') {
            Some((page, fragment)) => (page, encoded_fragment(fragment)?),
            None => (login_url, String::new()),
        };
        let uri = page.parse::<Uri>().ok()?;
        let url = match (uri.scheme_str(), uri.authority()) {
            (Some(scheme), Some(host)) => format!("{scheme}://{host}{}", uri.path()),
            (None, None) if is_path(uri.path()) => uri.path().to_owned(),
            _ => return None,
        };
        // Match the parameter NAME exactly, after percent-decoding:
        // `ref=nextgen` does not carry a `next` parameter, `%6Eext=/x` does.
        let kept = url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
            .filter(|(name, _)| name != param)
            .fold(String::new(), |mut kept, (name, value)| {
                kept.push('&');
                kept.push_str(&encoded(&name));
                kept.push('=');
                kept.push_str(&encoded(&value));
                kept
            });
        Some(Self {
            url,
            kept,
            param: encoded(param),
            fragment,
        })
    }

    /// The answer to a request a gate refused: `307 Temporary Redirect` to
    /// the login page, with the path and query the request whose head is
    /// `parts` asked for, as axum's `OriginalUri` reads them, in the
    /// parameter ([`on_this_origin`]).
    pub(crate) fn redirect(&self, parts: &Parts) -> Response {
        let wanted = parts
            .extensions
            .get::<OriginalUri>()
            .map_or(&parts.uri, |original| &original.0);
        Redirect::temporary(&self.url_for(wanted)).into_response()
    }

    /// The URL of the login page for a request that asked for `wanted`.
    fn url_for(&self, wanted: &Uri) -> String {
        let Self {
            url,
            kept,
            param,
            fragment,
        } = self;
        let wanted = encoded(&on_this_origin(wanted));
        format!("{url}?{param}={wanted}{kept}{fragment}")
    }
}

/// Whether a browser resolves `path` on the origin it came from: it begins
/// with one slash. A slash or a backslash behind the first begins a host.
fn is_path(path: &str) -> bool {
    path.strip_prefix('/')
        .is_some_and(|rest| !rest.starts_with(SLASHES))
}

/// The path and query of `uri`, as a reference a browser resolves on this
/// application's own origin. The scheme and the host an HTTP/2 or
/// absolute-form request carries are left out. A run of slashes the path
/// begins with becomes one slash, and a backslash counts as a slash, as it
/// does in a browser: `//other.example/x`, which a link to this application
/// can ask for, would otherwise be read as another host by the login page
/// that follows the parameter. A path that begins with several once its dot
/// segments are resolved (`/.//other.example/x`) is replaced by the resolved
/// one, for a page that resolves the parameter and then follows the path
/// alone. A target that is no path (`*`) is `/`.
fn on_this_origin(uri: &Uri) -> String {
    if !uri.path().starts_with(SLASHES) {
        return "/".to_string();
    }
    let mut path = format!("/{}", uri.path().trim_start_matches(SLASHES));
    let resolved = url::Url::parse("http://localhost").and_then(|base| base.join(&path));
    match resolved {
        Ok(resolved) if !resolved.path().starts_with("//") => {}
        Ok(resolved) => path = format!("/{}", resolved.path().trim_start_matches(SLASHES)),
        Err(_) => path = "/".to_string(),
    }
    match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path,
    }
}

/// `text` as a name or a value of a query.
fn encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// `fragment` with its `#`, as a browser writes it: what no header carries
/// is percent-encoded, and a line break is left out.
fn encoded_fragment(fragment: &str) -> Option<String> {
    let mut url = url::Url::parse("http://localhost").ok()?;
    url.set_fragment(Some(fragment));
    url.fragment().map(|fragment| format!("#{fragment}"))
}

#[cfg(test)]
mod tests;
