//! Cookie-header parsing helpers.
//!
//! Single zero-alloc cookie scan shared by [`crate::session::layer`]
//! and [`crate::middleware::csrf`]. The `max_value_bytes` parameter is
//! mandatory so neither call site can forget the DoS cap: a malicious
//! client cannot ship arbitrary-length cookie values into the middleware
//! hot path.
//!
//! # Why borrow-and-iterate instead of `Cookie::split_parse`
//!
//! `cookie::Cookie::split_parse` takes ownership of the input
//! string and re-allocates each parsed pair. On a hot middleware that
//! runs on every authenticated request, that was the dominant per-request
//! allocation in flame graphs. The borrow-based scan here keeps
//! everything on the request's existing buffer until the matching pair
//! is found, then allocates exactly once for the returned `String`.

use axum::http::HeaderMap;
use axum::http::header;

/// Default per-cookie-value DoS cap, in bytes.
///
/// 4 KiB leaves abundant headroom for application-supplied cookie
/// schemes (the legitimate axess session cookie is ~65 bytes;
/// the `cookie` docs recommend staying well under the 4 KiB RFC 6265
/// soft limit) while bounding the worst-case scan + clone a malicious
/// client can force on any middleware hot path that runs
/// [`extract_named_cookie`].
///
/// Provided so call sites don't have to invent their own constant; the
/// session layer and CSRF middleware both pass this. Adopters with a
/// stricter or looser policy can pass their own `usize` instead.
pub const MAX_COOKIE_VALUE_BYTES: usize = 4096;

/// The `(name, value)` pairs of a request's `Cookie` fields, in order.
///
/// A pair without `=`, or one that is not UTF-8, is passed over alone.
/// Another host of the site can plant a cookie with any bytes a header field
/// takes, and a browser sends it in the field that carries the genuine ones,
/// so nothing a pair holds may cost its neighbours.
///
/// Spaces and tabs around a name and a value are dropped, and no other white
/// space: a browser keeps `__Host-` names for the host itself, and a name
/// that starts with a no-break space is not one of them.
pub(crate) fn cookie_pairs(headers: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    let blank = |c: char| c == ' ' || c == '\t';
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|field| field.as_bytes().split(|byte| *byte == b';'))
        .filter_map(|pair| std::str::from_utf8(pair).ok()?.split_once('='))
        .map(move |(name, value)| (name.trim_matches(blank), value.trim_matches(blank)))
}

/// Extract the value of a single cookie by name from a request's
/// `Cookie:` headers.
///
/// Every `Cookie:` header field is read (HTTP/2 clients may split cookies
/// across several fields), and every `name=value` pair in each. Returns
/// `Some(value.to_string())` when the name occurs with one distinct value
/// whose trimmed length is at most `max_value_bytes`. Returns `None` if:
///
/// - No `Cookie:` header is present, or no pair in one matches `name`. A pair
///   that is not UTF-8 or has no `=` is passed over, and hides no other.
/// - Every matching value is longer than `max_value_bytes`; a `tracing::warn!`
///   with the cookie name and observed length is emitted for each. An over-cap
///   duplicate next to an in-cap one is skipped, not fatal.
/// - The name occurs with **different** values. A browser sends several
///   cookies of one name when a sibling subdomain or a more specific path
///   has set one ("cookie tossing"), in an order the page cannot control, so
///   taking the first would let an attacker's value shadow the real one.
///   Refusing to choose treats the request as having no cookie. Repeats of
///   the same value are harmless and are accepted.
///
///   The price is a denial of service: an attacker who can plant a second
///   cookie of the same name (a sibling subdomain, or a man in the middle on
///   plain HTTP) makes the victim's session read as absent on every request
///   until the planted cookie expires. Only a `__Host-` name (`Secure`, path
///   `/`, no `Domain`) stops that: the browser refuses such a cookie from any
///   other host or path.
///
/// `max_value_bytes` is **mandatory**: there is no "no-cap" sentinel.
/// Pass a sensible constant per use site (the session layer and CSRF
/// middleware both pass 4096, which leaves headroom for application-
/// chosen cookie schemes while bounding the worst-case scan + clone).
pub fn extract_named_cookie(
    headers: &HeaderMap,
    name: &str,
    max_value_bytes: usize,
) -> Option<String> {
    let mut found: Option<&str> = None;
    for (pair_name, value) in cookie_pairs(headers) {
        if pair_name != name {
            continue;
        }
        if value.len() > max_value_bytes {
            tracing::warn!(
                cookie_name = name,
                value_bytes = value.len(),
                cap_bytes = max_value_bytes,
                "cookie value exceeds DoS cap, rejecting"
            );
            continue;
        }
        match found {
            None => found = Some(value),
            Some(first) if first == value => {}
            Some(_) => {
                tracing::warn!(
                    cookie_name = name,
                    "cookie name appears with different values; treating the cookie as absent"
                );
                return None;
            }
        }
    }
    found.map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers_with_cookie(cookie: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_str(cookie).unwrap());
        h
    }

    #[test]
    fn returns_none_when_header_absent() {
        let h = HeaderMap::new();
        assert_eq!(extract_named_cookie(&h, "axess.sid", 4096), None);
    }

    #[test]
    fn extracts_single_named_cookie() {
        let h = headers_with_cookie("axess.sid=abc123");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some("abc123".to_string())
        );
    }

    #[test]
    fn extracts_named_cookie_among_many() {
        let h = headers_with_cookie("foo=1; axess.sid=abc123; bar=hello");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some("abc123".to_string())
        );
    }

    #[test]
    fn whitespace_around_pairs_is_tolerated() {
        let h = headers_with_cookie("  foo=1;  axess.sid =   abc123 ; bar=hello  ");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some("abc123".to_string())
        );
    }

    /// Another host of the site can plant a cookie with any bytes a header
    /// field takes. It costs its own pair and no other.
    #[test]
    fn a_pair_outside_ascii_or_utf8_hides_no_other() {
        for planted in ["theme=caf\u{e9}".as_bytes(), b"theme=\xff", b"\xff"] {
            for (before, after) in [(planted, &b"x=1"[..]), (b"x=1", planted)] {
                let field = [before, b"axess.sid=abc", after].join(&b"; "[..]);
                let mut h = HeaderMap::new();
                h.insert(header::COOKIE, HeaderValue::from_bytes(&field).unwrap());
                assert_eq!(
                    extract_named_cookie(&h, "axess.sid", 4096),
                    Some("abc".to_string()),
                    "{field:?}"
                );
            }
        }
    }

    /// A browser applies the rules of `__Host-` to a name that starts with
    /// it. A name that starts with a no-break space does not, so any host of
    /// the site can set it, and it is never read as the name without.
    #[test]
    fn only_spaces_and_tabs_are_trimmed_off_a_name() {
        for space in ["\u{a0}", "\u{2000}", "\u{85}"] {
            let field = format!("{space}__Host-axess.sid=planted");
            let mut h = HeaderMap::new();
            h.insert(
                header::COOKIE,
                HeaderValue::from_bytes(field.as_bytes()).unwrap(),
            );
            assert_eq!(extract_named_cookie(&h, "__Host-axess.sid", 4096), None);
            h.append(
                header::COOKIE,
                HeaderValue::from_static("__Host-axess.sid=own"),
            );
            assert_eq!(
                extract_named_cookie(&h, "__Host-axess.sid", 4096),
                Some("own".to_string())
            );
        }
    }

    #[test]
    fn returns_none_for_unmatched_name() {
        let h = headers_with_cookie("foo=1; bar=2");
        assert_eq!(extract_named_cookie(&h, "axess.sid", 4096), None);
    }

    #[test]
    fn rejects_value_exceeding_cap() {
        // 5-byte value with a 4-byte cap; must reject with None.
        let h = headers_with_cookie("axess.sid=12345");
        assert_eq!(extract_named_cookie(&h, "axess.sid", 4), None);
    }

    #[test]
    fn cap_at_exact_boundary_accepts() {
        // 4-byte value with a 4-byte cap; must accept.
        let h = headers_with_cookie("axess.sid=1234");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4),
            Some("1234".to_string())
        );
    }

    #[test]
    fn malformed_pair_without_equals_skipped() {
        // A leading pair without `=` MUST NOT short-circuit the scan;
        // an attacker who can inject one well-formed cookie via prior
        // XSS or a downstream service could otherwise prepend
        // `garbage; ` to deny every legitimate cookie that follows.
        // The valid `axess.sid=abc` after the malformed entry must
        // still be found.
        let h = headers_with_cookie("noequals; axess.sid=abc");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some("abc".to_string())
        );
    }

    #[test]
    fn malformed_pair_trailing_still_finds_earlier_match() {
        // Symmetric: a trailing malformed pair must not invalidate the
        // earlier valid match either.
        let h = headers_with_cookie("axess.sid=abc; noequals");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some("abc".to_string())
        );
    }

    #[test]
    fn empty_value_is_returned_as_empty_string() {
        // `axess.sid=` → empty value is a legitimate cookie shape.
        let h = headers_with_cookie("axess.sid=");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some(String::new())
        );
    }

    #[test]
    fn reads_a_cookie_from_a_later_header_field() {
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_static("foo=1"));
        h.append(header::COOKIE, HeaderValue::from_static("axess.sid=abc"));
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some("abc".to_string())
        );
    }

    #[test]
    fn over_cap_duplicate_is_skipped_not_fatal() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("axess.sid=toolong"),
        );
        h.append(header::COOKIE, HeaderValue::from_static("axess.sid=ok"));
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4),
            Some("ok".to_string())
        );
    }

    #[test]
    fn same_name_with_different_values_is_treated_as_absent() {
        let h = headers_with_cookie("axess.sid=attacker; axess.sid=real");
        assert_eq!(extract_named_cookie(&h, "axess.sid", 4096), None);
        let mut split = HeaderMap::new();
        split.append(header::COOKIE, HeaderValue::from_static("axess.sid=a"));
        split.append(header::COOKIE, HeaderValue::from_static("axess.sid=b"));
        assert_eq!(extract_named_cookie(&split, "axess.sid", 4096), None);
    }

    #[test]
    fn same_name_with_the_same_value_is_accepted() {
        let h = headers_with_cookie("axess.sid=abc; x=1; axess.sid=abc");
        assert_eq!(
            extract_named_cookie(&h, "axess.sid", 4096),
            Some("abc".to_string())
        );
    }

    /// A cookie of another name with bytes outside ASCII is skipped on its own:
    /// it must not hide the cookies beside it in the same header field.
    #[test]
    fn a_non_ascii_cookie_does_not_hide_the_ones_beside_it() {
        let mut headers = HeaderMap::new();
        let field = HeaderValue::from_bytes("theme=é; axess.sid=abc".as_bytes()).unwrap();
        headers.insert(header::COOKIE, field);
        assert_eq!(
            extract_named_cookie(&headers, "axess.sid", 4096),
            Some("abc".to_string())
        );
    }
}
