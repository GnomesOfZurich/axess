use super::htu_names;

const KEY_PATH: &str = "https://acme.example/axess/device-key";

#[test]
fn an_exact_repetition_is_a_match_whatever_its_bytes() {
    for url in [
        KEY_PATH,
        "https://acme.example/reports/2026|q3",
        "https://acme.example/a^b",
        "https://acme.example/größe",
        "https://acme.example/100%",
        "not a uri at all",
    ] {
        assert!(htu_names(url, url), "{url}");
    }
}

#[test]
fn the_spellings_of_one_uri_are_held() {
    for claim in [
        "https://ACME.Example/axess/device-key",
        "HTTPS://acme.example/axess/device-key",
        "https://acme.example:443/axess/device-key",
        "https://acme.example:0443/axess/device-key",
        "https://acme.example:/axess/device-key",
        "https://acme.example/axess/device-key?x=1#y",
    ] {
        assert!(htu_names(claim, KEY_PATH), "{claim}");
        assert!(htu_names(KEY_PATH, claim), "{claim}, either side");
    }
    assert!(htu_names(
        "https://rs.example/a%2fb",
        "https://rs.example/a%2Fb"
    ));
    assert!(htu_names("https://rs.example", "https://rs.example/"));
    assert!(htu_names(
        "https://rs.example:08443/x",
        "https://rs.example:8443/x"
    ));
    assert!(htu_names("http://rs.example:80/x", "http://rs.example/x"));
    assert!(htu_names("https://[::1]:443/x", "https://[::1]/x"));
}

#[test]
fn bytes_outside_rfc_3986_are_compared_as_written() {
    let url = "https://acme.example/reports/2026|q3";
    assert!(htu_names("https://ACME.example/reports/2026|q3", url));
    assert!(
        !htu_names("https://acme.example/reports/2026%7Cq3", url),
        "an escape never names the raw byte"
    );
}

#[test]
fn another_request_is_refused() {
    for claim in [
        "https://acme.example:8443/axess/device-key",
        "https://acme.example:4430/axess/device-key",
        "https://acme.example:65536/axess/device-key",
        "https://other.example/axess/device-key",
        "https://acme.example/axess/elsewhere",
        "http://acme.example/axess/device-key",
        "https://u@acme.example/axess/device-key",
        "https://acme.example/axess/x/../device-key",
        "https://acme.example/axess/device%2Dkey",
        "https://bücher.example/axess/device-key",
        "https://acme.example/axess/device key",
        "https://acme.example/axess/device-key%zz",
        "ftp://acme.example/axess/device-key",
        "https:///axess/device-key",
    ] {
        assert!(!htu_names(claim, KEY_PATH), "{claim}");
    }
    assert!(!htu_names(
        "https://bücher.example/axess/device-key",
        "https://xn--bcher-kva.example/axess/device-key"
    ));
}

#[test]
fn the_cut_comes_first() {
    assert!(htu_names(&format!("{KEY_PATH}?x y"), KEY_PATH));
    assert!(htu_names(&format!("{KEY_PATH}#\u{1}"), KEY_PATH));
    assert!(!htu_names(
        "https://acme.example/axess/device key",
        KEY_PATH
    ));
}
