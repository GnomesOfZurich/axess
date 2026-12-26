//! What a request presents: whether it is state-changing, the cookie and header/form
//! token it carries, and the check of that token against its session.

use super::*;

/// A state-changing request the CSRF check does not let through.
pub(super) enum Refused {
    /// The request does not pass the check, and this is why.
    Failed(crate::metrics::CsrfRefusal),
    /// The session the token is held to could not be checked.
    Unverified,
}

impl Refused {
    /// The answer: 403, counted as a refusal, for a request that failed the
    /// check, and the 503 of an outage, which refused no one, for the other.
    pub(super) fn answer(self, config: &CsrfConfig) -> Response<Body> {
        match self {
            Self::Failed(reason) => {
                config.metrics.csrf_rejected(reason);
                forbidden()
            }
            Self::Unverified => crate::unavailable::response(),
        }
    }
}

/// Decide whether a state-changing request carries a valid CSRF token.
///
/// Fails closed: with no session key there is nothing to bind the token to,
/// so the request is refused. The Origin/Referer check runs before any body
/// is buffered. On success the request is returned with its body intact (a
/// form-encoded body may have been read to find the token); on failure the
/// request is refused with [`Refused`]. A request whose session could not be
/// checked (`unverified`) is held to the origin, which needs no session, and
/// then answered as undecided: whether the client is signed in is not known,
/// so no handler that changes state runs for it.
pub(super) async fn validate_state_changing(
    mut req: Request<Body>,
    config: &CsrfConfig,
    (session_key, unverified): (Option<SessionKey>, bool),
    cookie_token: Option<&str>,
) -> Result<Request<Body>, Refused> {
    let method = req.method().clone();
    // Fail closed: without a session key we cannot verify the
    // binding. The CSRF step stands inside the sessions of its assembly,
    // so a request without the session is one a layer rebuilt without
    // its extensions; it is refused rather than validated unbound.
    let Some(session_key) = session_key else {
        tracing::error!(
            method = %method,
            route = %crate::logged_route::logged_route(req.extensions()),
            "csrf: no session id on a state-changing request: it reached the CSRF step \
             without the session the assembly's sessions leave on every request, so a layer \
             rebuilt it without its extensions; refused"
        );
        return Err(Refused::Failed(crate::metrics::CsrfRefusal::NoSession));
    };

    // Origin/Referer defence in depth, if configured. Runs
    // BEFORE the body-buffering path so a mismatched Origin
    // never triggers form-body extraction.
    if !config.allowed_origins.is_empty() && !origin_matches_allowed(&req, &config.allowed_origins)
    {
        tracing::warn!(
            method = %method,
            route = %crate::logged_route::logged_route(req.extensions()),
            "csrf: Origin/Referer validation failed"
        );
        return Err(Refused::Failed(crate::metrics::CsrfRefusal::OriginMismatch));
    }

    if unverified {
        tracing::warn!(
            target: "axess::session",
            method = %method,
            route = %crate::logged_route::logged_route(req.extensions()),
            "csrf: the session of a state-changing request could not be checked; answered 503"
        );
        return Err(Refused::Unverified);
    }

    // Extract the presented token, possibly by buffering a
    // form-urlencoded body. `req` may be re-created with its
    // body restored.
    let (extracted, req_after) = match extract_presented_token(req, config).await {
        Ok(pair) => pair,
        Err(reason) => {
            tracing::warn!(
                method = %method,
                reason = %reason,
                "csrf: request rejected during token extraction"
            );
            return Err(Refused::Failed(
                crate::metrics::CsrfRefusal::TokenUnreadable,
            ));
        }
    };
    req = req_after;
    let presented = extracted;
    let cookie_present = cookie_token;
    if !validate_pair(
        cookie_present,
        presented.as_deref(),
        session_key.as_bytes(),
        &config.signing_key,
    ) {
        tracing::warn!(
            method = %method,
            route = %crate::logged_route::logged_route(req.extensions()),
            cookie_present = cookie_present.is_some(),
            header_or_form_present = presented.is_some(),
            "csrf: token validation failed"
        );
        return Err(Refused::Failed(crate::metrics::CsrfRefusal::TokenInvalid));
    }
    Ok(req)
}

pub(super) fn is_state_changing(method: &axum::http::Method) -> bool {
    // A deny-list of the SAFE methods (RFC 9110 §9.2.1), not an allow-list
    // of the unsafe ones: PURGE, MKCOL, LOCK, PROPPATCH and any custom method
    // change state and were skipped by the old list. CONNECT opens a socket:
    // no page can put a token on it, and the Origin gate has judged it.
    !matches!(
        *method,
        axum::http::Method::GET
            | axum::http::Method::HEAD
            | axum::http::Method::OPTIONS
            | axum::http::Method::TRACE
            | axum::http::Method::CONNECT
    )
}

pub(super) fn extract_cookie_token(req: &Request<Body>, cookie_name: &str) -> Option<String> {
    // Delegates to the shared `utils::cookies` helper. The cap is
    // enforced inside the helper; CSRF passes its own `MAX_COOKIE_VALUE_BYTES`
    // constant so the value is auditable next to the rest of the CSRF
    // configuration.
    crate::cookies::extract_named_cookie(req.headers(), cookie_name, MAX_COOKIE_VALUE_BYTES)
}

/// Return the presented CSRF token and the (possibly-rebuilt) request.
///
/// Extraction order:
///
/// 1. Header (`config.header_name`): no body cost. Standard for AJAX.
/// 2. Form field (`config.form_field_name`): only if the request is
///    `application/x-www-form-urlencoded`. Buffers the body up to
///    `config.form_body_limit` bytes, parses for the field, then restores
///    the (in-memory) body into the request so downstream handlers still
///    read the form normally.
///
/// Multipart form data (`multipart/form-data`) is deliberately NOT
/// supported: extracting one field would parse the entire upload,
/// which is the wrong tradeoff for CSRF middleware. JS-driven multipart
/// clients should set the header instead.
///
/// Returns `Err(reason)` when the request declares (or streams) a
/// body larger than `form_body_limit` on the form-field path: the
/// caller fails the request closed rather than let a hostile client
/// exhaust memory.
pub(super) async fn extract_presented_token(
    req: Request<Body>,
    config: &CsrfConfig,
) -> Result<(Option<String>, Request<Body>), &'static str> {
    // Header path first; if present, the body stays untouched.
    if let Some(value) = req.headers().get(config.header_name.as_ref())
        && let Ok(s) = value.to_str()
        && !s.is_empty()
    {
        return Ok((Some(s.to_string()), req));
    }

    // Form-field path is scoped to state-changing requests carrying an
    // urlencoded body. Anything else: no form field to look at, return
    // `None` with the request untouched.
    if !is_form_urlencoded(req.headers()) {
        return Ok((None, req));
    }

    // Reject up front if the client declared a body larger than the cap.
    if let Some(declared) = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && declared > config.form_body_limit
    {
        return Err("form body exceeds csrf buffer cap");
    }

    // Split, buffer, parse, restore. `axum::body::to_bytes` enforces
    // the cap even for chunked bodies with no Content-Length.
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, config.form_body_limit).await {
        Ok(b) => b,
        Err(_) => return Err("form body exceeds csrf buffer cap"),
    };
    let field = url::form_urlencoded::parse(&bytes)
        .find(|(k, _)| k.as_ref() == config.form_field_name.as_ref())
        .map(|(_, v)| v.into_owned())
        .filter(|s| !s.is_empty());
    let restored = Request::from_parts(parts, Body::from(bytes));
    Ok((field, restored))
}

/// Whether a request's body is `application/x-www-form-urlencoded`, the
/// one body the token is read from.
pub(super) fn is_form_urlencoded(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            let base = s.split(';').next().unwrap_or("").trim();
            base.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}
