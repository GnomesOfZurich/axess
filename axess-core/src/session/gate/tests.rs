//! Tests of the login redirect URL a gate built with `redirect_to` answers
//! with.

use super::*;

fn run(url: &str) -> String {
    LoginPage::new(url, "next")
        .expect("a login page")
        .url_for(&"/back".parse().unwrap())
}

#[test]
fn a_parameter_that_merely_contains_the_name_is_kept_beside_it() {
    assert_eq!(run("/login?ref=nextgen"), "/login?next=%2Fback&ref=nextgen");
    assert_eq!(run("/login?utm=next"), "/login?next=%2Fback&utm=next");
}

/// A page the login URL names itself gives way to the page the request asked
/// for, however the name is written, and its other parameters stay.
#[test]
fn the_page_asked_for_takes_the_place_of_one_the_login_url_names() {
    assert_eq!(run("/login?next=/home"), "/login?next=%2Fback");
    assert_eq!(
        run("/login?a=1&next=/home&b=x+y"),
        "/login?next=%2Fback&a=1&b=x+y"
    );
    assert_eq!(run("/login?%6Eext=/home"), "/login?next=%2Fback");
}

#[test]
fn no_query_gets_the_redirect() {
    assert_eq!(run("/login"), "/login?next=%2Fback");
    assert_eq!(
        run("https://id.example.org/login?a=1"),
        "https://id.example.org/login?next=%2Fback&a=1"
    );
}

/// Only a path or a whole URL names a page: a bare word reads as a host.
#[test]
fn what_no_browser_can_be_sent_to_is_no_login_page() {
    for url in [
        "",
        "login",
        "log in",
        "/log in",
        "id.example.org",
        "*",
        "http://",
    ] {
        assert_eq!(LoginPage::new(url, "next"), None, "{url:?}");
    }
}

/// Behind a first slash, a second one or a backslash begins a host for a
/// browser: such a URL is no path of this application, and names no scheme.
#[test]
fn a_path_a_browser_reads_as_another_host_is_no_login_page() {
    for url in [
        "//other.example/login",
        "/\\other.example/login",
        "///other.example/login",
        "/\\/other.example/login",
        "//",
        "//other.example/login?a=1#form",
    ] {
        assert_eq!(LoginPage::new(url, "next"), None, "{url:?}");
    }
    assert_eq!(run("/a//login"), "/a//login?next=%2Fback");
}

/// The fragment of a login URL names a place on the page. It stands behind
/// the query, written so that a header carries it.
#[test]
fn the_fragment_of_the_login_url_ends_the_redirect() {
    for (url, sent) in [
        ("/login#form", "/login?next=%2Fback#form"),
        ("/login?a=1#form", "/login?next=%2Fback&a=1#form"),
        (
            "https://id.example.org/login#/sign?in=1#b",
            "https://id.example.org/login?next=%2Fback#/sign?in=1#b",
        ),
        (
            "https://id.example.org#form",
            "https://id.example.org/?next=%2Fback#form",
        ),
        ("/login#", "/login?next=%2Fback#"),
        ("/login#zum Büro\n", "/login?next=%2Fback#zum%20B%C3%BCro"),
    ] {
        assert_eq!(run(url), sent, "{url:?}");
    }
    assert_eq!(LoginPage::new("#form", "next"), None);
}

/// A long address asked for is sent on whole: the redirect has no way to
/// fail once the gate is built.
#[test]
fn a_long_address_is_sent_on_whole() {
    let wanted: Uri = format!("/find?q={}", "%20".repeat(15_000)).parse().unwrap();
    let mut parts = axum::http::Request::new(()).into_parts().0;
    parts.uri = wanted;
    let answer = LoginPage::new("/login", "next").unwrap().redirect(&parts);
    assert_eq!(answer.status(), axum::http::StatusCode::TEMPORARY_REDIRECT);
    let sent = answer.headers()[axum::http::header::LOCATION].len();
    assert_eq!(sent, "/login?next=%2Ffind%3Fq%3D".len() + 5 * 15_000);
}

/// The `next` value for a request whose target is `asked`, decoded.
fn next_of(asked: &str) -> String {
    let login = LoginPage::new("/login", "next").expect("a login page");
    let sent = login.url_for(&asked.parse().unwrap());
    let (_, query) = sent.split_once('?').unwrap();
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(name, _)| name == "next")
        .map(|(_, value)| value.into_owned())
        .unwrap()
}

/// A link to this application such as `//other.example/x` asks for a path
/// that begins with two slashes. A browser reads that text, on its own, as
/// another host, and a backslash as a slash: a login page that follows the
/// parameter stays on the application's origin whatever was asked for.
#[test]
fn the_parameter_never_names_another_origin() {
    let base = url::Url::parse("https://app.example.org/login").unwrap();
    for asked in [
        "//other.example/x?a=1",
        "///other.example/x",
        "/\\other.example/x",
        "/\\/other.example/x",
        "http://other.example/x",
        "https://other.example//third.example/x",
        "/.//other.example/x",
        "/a/..//other.example/x?a=1",
        "/a/%2e%2E//other.example/x",
        "/a/..\\/other.example/x",
    ] {
        let next = next_of(asked);
        let followed = base.join(&next).unwrap();
        assert_eq!(followed.origin(), base.origin(), "{asked} became {next}");
        assert!(
            !followed.path().starts_with("//"),
            "{asked} became {next}, whose path alone names another host"
        );
    }
}

/// Over HTTP/2 the request's URI carries the scheme and the host; the
/// parameter is the path and the query, as it is over HTTP/1.1.
#[test]
fn the_parameter_is_the_path_and_query_whatever_the_http_version() {
    assert_eq!(
        next_of("/reports?year=1&q=a%2Fb"),
        "/reports?year=1&q=a%2Fb"
    );
    assert_eq!(
        next_of("https://app.example.org/reports?year=1&q=a%2Fb"),
        "/reports?year=1&q=a%2Fb"
    );
    assert_eq!(next_of("https://app.example.org"), "/");
    assert_eq!(
        next_of("/a//b"),
        "/a//b",
        "only the start of the path matters"
    );
    assert_eq!(next_of("/?next=//other.example"), "/?next=//other.example");
    assert_eq!(next_of("*"), "/", "the asterisk form names no page");
}

/// The login redirect implements no extractor: a gate reads the session
/// itself and hands the redirect only the request's head, so nothing here
/// reads the session for a handler under a state the stack's bounds do not
/// hold.
#[test]
fn the_login_redirect_implements_no_extractor() {
    let source = include_str!("../gate.rs");
    for extractor in ["FromRequestParts", "FromRequest<"] {
        assert!(
            !source.contains(extractor),
            "the login redirect implements {extractor}"
        );
    }
}
