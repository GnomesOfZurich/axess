// Fuzz the comparison of a proof's `htu` claim with the URL it was sent to,
// `htu_names`, which decides whether a DPoP or a device-key proof was made
// for this endpoint.
//
// Invariant: two texts name one URL exactly when a normal form written here
// with regular expressions, after RFC 9449 section 4.3 and RFC 3986 section
// 6.2, says so, or when they are the same text before the query and the
// fragment. The answer does not depend on which side is which, and a URL
// spelled in another way (its scheme and host in capitals, its default port
// written out, its escapes in lower case) is still itself.
//
// The comparison is private to `axess-factors`; its file is compiled into
// this target, as the bench that times it does.
//
// The input's first line is one side and the rest is the other.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use regex::{Captures, Regex};

#[path = "../../axess-factors/src/htu/compare.rs"]
mod compare;
use compare::htu_names;

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^((?i:https?))://(\[[^/@\]]*\]|[^/@:\[][^/@:]*)(?::([0-9]*))?(/.*)?$")
        .expect("the pattern compiles")
});
static NOT_IN_A_URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x20\x7F]").expect("the pattern compiles"));
static ESCAPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("%[0-9A-Fa-f]{2}").expect("the pattern compiles"));

fn upper_escapes(text: &str) -> String {
    ESCAPE
        .replace_all(text, |found: &Captures<'_>| found[0].to_ascii_uppercase())
        .into_owned()
}

fn without_query(text: &str) -> &str {
    text.split(['?', '#']).next().unwrap_or(text)
}

/// The scheme, the host, the port and the path of a URL, each in its normal
/// form.
fn normal(url: &str) -> Option<(String, String, u32, String)> {
    let url = without_query(url);
    if NOT_IN_A_URL.is_match(url) {
        return None;
    }
    let parts = URL.captures(url)?;
    let scheme = parts[1].to_ascii_lowercase();
    let default = if scheme == "https" { 443 } else { 80 };
    let port = match parts.get(3).map(|digits| digits.as_str()) {
        None | Some("") => default,
        Some(digits) => {
            let significant = digits.trim_start_matches('0');
            let port = if significant.is_empty() {
                0
            } else {
                significant.parse::<u32>().ok()?
            };
            Some(port).filter(|&port| port <= 65_535)?
        }
    };
    let path = parts.get(4).map_or("/", |path| path.as_str());
    Some((
        scheme,
        upper_escapes(&parts[2].to_ascii_lowercase()),
        port,
        upper_escapes(path),
    ))
}

fn same(left: &str, right: &str) -> bool {
    without_query(left) == without_query(right)
        || normal(left).is_some_and(|left| normal(right) == Some(left))
}

/// `url` in another spelling: capitals, its port written out, a query.
fn respelled((scheme, host, port, path): &(String, String, u32, String)) -> String {
    let lower = ESCAPE.replace_all(path, |found: &Captures<'_>| found[0].to_ascii_lowercase());
    format!(
        "{}://{}:0{port}{lower}?query#fragment",
        scheme.to_ascii_uppercase(),
        host.to_ascii_uppercase()
    )
}

fuzz_target!(|data: &str| {
    let (claim, url) = data.split_once('\n').unwrap_or((data, data));
    assert!(htu_names(claim, claim), "{claim:?} is itself");
    let expected = same(claim, url);
    assert_eq!(htu_names(claim, url), expected, "{claim:?} and {url:?}");
    assert_eq!(htu_names(url, claim), expected, "{url:?} and {claim:?}");
    if let Some(parts) = normal(claim) {
        let other = respelled(&parts);
        assert!(htu_names(&other, claim), "{other:?} is {claim:?}");
        assert_eq!(htu_names(&other, url), normal(url) == Some(parts));
    }
});
