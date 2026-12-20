//! The comparison itself, in a file of its own so that the bench that
//! times it (`benches/htu_compare.rs`) builds it without its tests.

use std::fmt::Write as _;

/// Whether a proof's `htu` names `url`, as RFC 9449 section 4.3 has a
/// server compare them: each without its query and fragment, equal as
/// written, or equal after RFC 3986's normalisation of the scheme's and the
/// host's case, a default or empty port, an empty path, and the hex digits
/// of a percent-escape.
///
/// A side that is not an `http` or `https` URI (a space or a control byte
/// before its query, user information, an empty host, a port that is not
/// digits or is above 65535) matches only its exact repetition.
pub(crate) fn htu_names(htu: &str, url: &str) -> bool {
    let (claim, server) = (cut(htu), cut(url));
    if claim == server {
        return true;
    }
    match (normal_form(claim), normal_form(server)) {
        (Some(claim), Some(server)) => claim == server,
        _ => false,
    }
}

/// `text` up to its first `?` or `#`: the part a request's URI is compared
/// on.
fn cut(text: &str) -> &str {
    text.find(['?', '#']).map_or(text, |at| &text[..at])
}

/// The normal form of a cut side, or `None` when it is no `http` or `https`
/// URI.
fn normal_form(cut: &str) -> Option<String> {
    if cut.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return None;
    }
    let (scheme, rest) = cut.split_once("://")?;
    let (scheme, default_port) = if scheme.eq_ignore_ascii_case("https") {
        ("https", 443)
    } else if scheme.eq_ignore_ascii_case("http") {
        ("http", 80)
    } else {
        return None;
    };
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    if authority.contains('@') {
        return None;
    }
    let (host, port) = split_host_port(authority)?;
    if host.is_empty() {
        return None;
    }
    let port = match port {
        None | Some("") => None,
        Some(digits) => Some(port_number(digits)?).filter(|&port| port != default_port),
    };
    // The one allocation: the form is never longer than the cut side, but
    // for the `/` an empty path gains.
    let mut out = String::with_capacity(cut.len() + 1);
    out.push_str(scheme);
    out.push_str("://");
    push_escapes_upper(&mut out, host, true);
    if let Some(port) = port {
        // Writing to a `String` cannot fail.
        let _ = write!(out, ":{port}");
    }
    if path.is_empty() {
        out.push('/');
    } else {
        push_escapes_upper(&mut out, path, false);
    }
    Some(out)
}

/// The host and the port text of an authority: an IP literal in brackets
/// keeps its colons, any other host ends at its first colon.
fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let (host, after) = authority.split_at(close + 1);
        return match after {
            "" => Some((host, None)),
            _ => Some((host, Some(after.strip_prefix(':')?))),
        };
    }
    Some(match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    })
}

/// A port of RFC 3986's `*DIGIT` read as a decimal number, leading zeros
/// included, or `None` when it is not digits or is above 65535.
fn port_number(digits: &str) -> Option<u16> {
    let mut value: u32 = 0;
    for byte in digits.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
        if value > u32::from(u16::MAX) {
            return None;
        }
    }
    u16::try_from(value).ok()
}

/// `text` onto `out`, the two hex digits of every percent-escape upper-cased,
/// every other ASCII letter lower-cased when `lower` asks it (a host), and
/// every other byte as written.
fn push_escapes_upper(out: &mut String, text: &str, lower: bool) {
    let bytes = text.as_bytes();
    let mut at = 0;
    while let Some(offset) = text[at..].find('%') {
        let start = at + offset;
        push_cased(out, &text[at..start], lower);
        match bytes.get(start + 1..start + 3) {
            Some(&[high, low]) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() => {
                out.push('%');
                out.push(char::from(high.to_ascii_uppercase()));
                out.push(char::from(low.to_ascii_uppercase()));
                at = start + 3;
            }
            _ => {
                out.push('%');
                at = start + 1;
            }
        }
    }
    push_cased(out, &text[at..], lower);
}

/// `text` onto `out`, its ASCII letters lower-cased when `lower` asks it.
fn push_cased(out: &mut String, text: &str, lower: bool) {
    if lower {
        out.extend(text.chars().map(|c| c.to_ascii_lowercase()));
    } else {
        out.push_str(text);
    }
}
