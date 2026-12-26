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

/// A side that holds a control byte or a space is no URI, so no other
/// spelling of it is held either.
#[test]
fn a_space_or_a_control_byte_leaves_only_the_exact_repetition() {
    for byte in ['\0', '\t', '\n', '\u{1f}', ' ', '\u{7f}'] {
        let (claim, url) = (
            format!("https://ACME.example/a{byte}b"),
            format!("https://acme.example/a{byte}b"),
        );
        assert!(!htu_names(&claim, &url), "{claim:?}");
        assert!(htu_names(&url, &url), "{url:?}");
    }
    assert!(htu_names(
        "https://ACME.example/a!~",
        "https://acme.example/a!~"
    ));
}

/// The highest port is a port, and one past it is none, however many digits
/// it is written with: a number that would wrap to 443 is not 443.
#[test]
fn a_port_is_read_up_to_65535_and_never_wraps() {
    assert!(htu_names(
        "https://acme.example:065535/x",
        "https://acme.example:65535/x"
    ));
    for port in [
        "65536",
        "065536",
        "65979",
        "4294967739",
        "18446744073709552059",
    ] {
        let claim = format!("https://acme.example:{port}/x");
        assert!(!htu_names(&claim, "https://acme.example/x"), "{port}");
        let zeroed = format!("https://acme.example:0{port}/x");
        assert!(!htu_names(&zeroed, &claim), "{port} with a leading zero");
    }
}

/// Only the two hex digits of an escape are read in either case. A `%`
/// that begins no escape is a byte like any other, and what follows it
/// keeps its case.
#[test]
fn a_percent_sign_without_two_hex_digits_is_compared_as_written() {
    for (one, other) in [("%zz", "%ZZ"), ("%az", "%Az"), ("%za", "%zA"), ("%a", "%A")] {
        let (one, other) = (
            format!("https://ACME.example/{one}"),
            format!("https://acme.example/{other}"),
        );
        assert!(!htu_names(&one, &other), "{one} and {other}");
        assert!(htu_names(&one, &one.replace("ACME", "acme")));
    }
    assert!(htu_names(
        "https://ACME.example/%é",
        "https://acme.example/%é"
    ));
    assert!(htu_names(
        "https://a.example/%C3%a9",
        "https://a.example/%c3%A9"
    ));
}
