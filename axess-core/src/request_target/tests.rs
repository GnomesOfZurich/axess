use super::RequestHost;
use crate::middleware::csrf::guards::normalize_origin;
use axum::http::uri::Scheme;
use axum::http::{HeaderMap, HeaderValue, Uri, header};

/// Hosts as a request may write them.
const CORPUS: &[&str] = &[
    "acme.example",
    "ACME.Example",
    "acme.example:443",
    "acme.example:80",
    "acme.example:8443",
    "acme.example:",
    "acme.example:0443",
    "bücher.example",
    "xn--bcher-kva.example",
    "XN--BCHER-KVA.example:443",
    "%61cme.example",
    "192.0.2.1",
    "192.0.2.1:8080",
    "127.1",
    "[::1]",
    "[::1]:8443",
    "[0:0:0:0:0:0:0:1]",
    "acme.example.",
];

#[test]
fn the_origin_is_the_one_url_serializes() {
    for scheme in [Scheme::HTTPS, Scheme::HTTP] {
        for host in CORPUS {
            let ours = RequestHost::parse(host).map(|h| h.origin(&scheme));
            let theirs = normalize_origin(&format!("{scheme}://{host}"));
            assert_eq!(ours, theirs, "{scheme}://{host}");
        }
    }
}

#[test]
fn parse_refuses_what_is_no_authority() {
    for authority in [
        "",
        "u@acme.example",
        "acme.example/x",
        "acme.example?x",
        "acme.example#x",
        "acme example",
        ":443",
        "acme.example:65536",
        "acme.example:x",
        "a<b.example",
        "[::1",
    ] {
        assert_eq!(RequestHost::parse(authority), None, "{authority:?}");
    }
}

#[test]
fn the_name_and_port_are_held_normalised() {
    let host = RequestHost::parse("ACME.example:0443").unwrap();
    assert_eq!(host.name(), "acme.example");
    assert_eq!(host.port(), Some(443));
    assert_eq!(host.origin(&Scheme::HTTPS), "https://acme.example");
    assert_eq!(
        RequestHost::parse("acme.example.").unwrap().name(),
        "acme.example.",
        "a trailing dot is kept"
    );
}

fn headers(hosts: &[&str]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for host in hosts {
        map.append(header::HOST, HeaderValue::from_str(host).unwrap());
    }
    map
}

#[test]
fn from_target_reads_one_source_or_two_that_agree() {
    let origin_form: Uri = "/login".parse().unwrap();
    let absolute: Uri = "https://acme.example/login".parse().unwrap();
    assert_eq!(
        RequestHost::from_target(&origin_form, &headers(&["acme.example"]))
            .unwrap()
            .name(),
        "acme.example"
    );
    assert_eq!(
        RequestHost::from_target(&absolute, &HeaderMap::new())
            .unwrap()
            .name(),
        "acme.example"
    );
    assert!(
        RequestHost::from_target(&absolute, &headers(&["acme.example:443"])).is_some(),
        "the written default port agrees with the scheme's"
    );
    assert_eq!(
        RequestHost::from_target(&absolute, &headers(&["other.example"])),
        None,
        "a Host that disagrees with the authority names none"
    );
    assert_eq!(
        RequestHost::from_target(&origin_form, &headers(&["acme.example", "acme.example"])),
        None,
        "two Host values name none"
    );
    assert_eq!(
        RequestHost::from_target(&origin_form, &HeaderMap::new()),
        None
    );
}
