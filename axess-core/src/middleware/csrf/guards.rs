//! Request and configuration guards of the CSRF layer: origin matching, the
//! WebSocket upgrade test and the cookie-name prefix rules.

use axum::{
    body::Body,
    extract::Request,
    http::{Method, header},
};
use cookie::SameSite;
use std::sync::Arc;
use url::Url;

/// Canonicalize an origin string ("scheme://host[:port]") to a form suitable
/// for exact-match comparison against the allow-list.
///
/// Only an `http` or `https` URL has an origin here: any other scheme is
/// refused before its origin is read. A browser sends no other scheme in
/// `Origin` or `Referer`, and the origin of a `blob:` URL is the origin of
/// the URL it wraps. `url` releases before 2.5.9 read that origin by
/// recursing once per `blob:` prefix, so a header of nested prefixes, which
/// a client with no session can send, exhausts the stack.
///
/// Delegates to [`url::Url::origin`] so the comparison honours RFC 6454:
/// scheme + host are compared case-insensitively, `userinfo@` is stripped,
/// and the default port is dropped. Origins serialize to
/// `"scheme://host[:port]"`; an opaque origin (`"null"`) is rejected.
pub(crate) fn normalize_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    match parsed.origin() {
        url::Origin::Tuple(..) => Some(parsed.origin().ascii_serialization()),
        url::Origin::Opaque(_) => None,
    }
}

impl super::CsrfConfig {
    /// An allow-list entry as the comparison holds it, or `None` when the
    /// entry is not an origin.
    ///
    /// Stricter than [`normalize_origin`], which reads the origin of any
    /// `http` or `https` URL: an entry is refused when it names a username
    /// or a password, a path other than `/`, a query or a fragment, even an
    /// empty one. Such an entry is not the origin it reduces to, and
    /// userinfo hides what it reduces to: `https://app.example@evil.example`
    /// is the origin `https://evil.example`. What [`normalize_origin`]
    /// folds is still folded: the scheme and host compare without regard to
    /// case, and the scheme's default port is dropped, so
    /// `HTTPS://App.Example:443` is the entry `https://app.example`.
    pub(crate) fn strict_origin(raw: &str) -> Option<String> {
        let parsed = Url::parse(raw).ok()?;
        let origin_only = parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.path() == "/"
            && parsed.query().is_none()
            && parsed.fragment().is_none();
        if origin_only {
            normalize_origin(raw)
        } else {
            None
        }
    }
}

/// Compare the request's `Origin` (fallback `Referer`-derived) origin
/// against the allowed list. Any missing / malformed / non-matching
/// case fails closed.
pub(crate) fn origin_matches_allowed(req: &Request<Body>, allowed: &[Arc<str>]) -> bool {
    // Origin first: browsers set it on cross-origin state-changing
    // requests. `Origin: null` (opaque origin, cross-origin redirect,
    // sandboxed iframe) is normalized to `None` and treated as failure.
    if let Some(header) = req.headers().get(header::ORIGIN) {
        let Ok(s) = header.to_str() else { return false };
        let Some(origin) = normalize_origin(s) else {
            return false;
        };
        return allowed.iter().any(|a| a.as_ref() == origin);
    }

    // Fall back to Referer: some browsers omit Origin on same-origin
    // POSTs. Extract the origin component and match. If Referer is
    // absent AND Origin was absent, fail closed (attacker can strip
    // both).
    let Some(referer) = req.headers().get(header::REFERER) else {
        return false;
    };
    let Ok(referer_str) = referer.to_str() else {
        return false;
    };
    let Some(origin) = normalize_origin(referer_str) else {
        return false;
    };
    allowed.iter().any(|a| a.as_ref() == origin)
}

/// Whether the request's `Origin`, when it has one, is the request's own
/// host under an expected scheme: `https` alone when the deployment's
/// cookies are `Secure`, `http` or `https` otherwise. The host is read
/// through [`RequestHost`](crate::request_target::RequestHost): the `Host`
/// header and the request target's authority (HTTP/2 carries it there),
/// which must agree when both are present.
///
/// A request with no `Origin` passes: a browser sends one on every
/// WebSocket upgrade, so its absence means a non-browser client, which has
/// no ambient cookies a cross-site page could borrow. A malformed `Origin`,
/// an opaque one (`null`), or a request with no host fails closed.
pub(crate) fn origin_is_own_host(req: &Request<Body>, secure: bool) -> bool {
    let Some(header) = req.headers().get(header::ORIGIN) else {
        return true;
    };
    let Some(origin) = header.to_str().ok().and_then(normalize_origin) else {
        return false;
    };
    // Two hosts that disagree, or two `Host` values, name no host.
    let Some(host) = crate::request_target::RequestHost::from_target(req.uri(), req.headers())
    else {
        return false;
    };
    let schemes: &[axum::http::uri::Scheme] = if secure {
        &[axum::http::uri::Scheme::HTTPS]
    } else {
        &[
            axum::http::uri::Scheme::HTTP,
            axum::http::uri::Scheme::HTTPS,
        ]
    };
    schemes.iter().any(|scheme| host.origin(scheme) == origin)
}

/// Whether `req` asks to upgrade to a WebSocket: `Upgrade: websocket` with
/// `Connection` listing `upgrade`, both compared case-insensitively, or the
/// `CONNECT` of HTTP/2 and HTTP/3, which carries neither (RFC 8441, RFC 9220).
/// A `CONNECT` is what a server hands an application for an extended connect
/// only, and is judged by the method alone: one for another protocol is as
/// much a tunnel a browser opens with the user's cookies.
pub(crate) fn is_websocket_upgrade(req: &Request<Body>) -> bool {
    if req.method() == Method::CONNECT {
        return true;
    }
    let headers = req.headers();
    let names = |name: header::HeaderName, token: &str| {
        headers.get_all(name).iter().any(|value| {
            value
                .to_str()
                .is_ok_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
        })
    };
    names(header::UPGRADE, "websocket") && names(header::CONNECTION, "upgrade")
}

/// The cookie attributes no browser stores, named: a browser drops a
/// `__Host-` or `__Secure-` cookie set without `Secure` (and a `__Host-` one
/// with a path other than `/`), and a `SameSite=None` cookie without
/// `Secure`, so the CSRF cookie would never arrive and every state-changing
/// request would fail. `None` when the attributes stand.
pub(super) fn cookie_rules_refusal(
    name: &str,
    secure: bool,
    path: &str,
    same_site: SameSite,
) -> Option<String> {
    use crate::session::config::has_prefix_ignoring_case;
    if !crate::session::config::is_valid_cookie_path(path) {
        return Some(
            "CsrfConfig: path must start with '/' and contain no ';' or control characters"
                .to_owned(),
        );
    }
    if same_site == SameSite::None && !secure {
        return Some(
            "CsrfConfig: `SameSite=None` requires `secure = true` (browsers reject the cookie otherwise)"
                .to_owned(),
        );
    }
    if has_prefix_ignoring_case(name, "__Host-") {
        if !secure {
            return Some(format!(
                "CsrfConfig: cookie name `{name}` requires `secure = true`"
            ));
        }
        if path != "/" {
            return Some(format!(
                "CsrfConfig: cookie name `{name}` requires `path = \"/\"`"
            ));
        }
    } else if has_prefix_ignoring_case(name, "__Secure-") && !secure {
        return Some(format!(
            "CsrfConfig: cookie name `{name}` requires `secure = true`"
        ));
    }
    None
}
