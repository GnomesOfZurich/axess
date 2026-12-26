//! The origins a configuration holds and the origin it answers a request.

use super::*;

fn request(host: Option<&str>, authority: Option<&str>) -> axum::http::Request<()> {
    let uri = match authority {
        Some(authority) => format!("https://{authority}/axess/device-key"),
        None => "/axess/device-key".to_string(),
    };
    let mut builder = axum::http::Request::post(uri);
    if let Some(host) = host {
        builder = builder.header(axum::http::header::HOST, host);
    }
    builder.body(()).unwrap()
}

fn origin(config: &DeviceKeyConfig, request: &axum::http::Request<()>) -> Option<String> {
    config.origin_for(RequestHead::of(request))
}

#[test]
fn one_origin_answers_every_request() {
    let config = DeviceKeyConfig::new("https://app.example");
    assert_eq!(
        origin(&config, &request(Some("elsewhere.example"), None)).as_deref(),
        Some("https://app.example")
    );
}

/// Two tenants on two hosts: each request is held to the origin of the
/// host it was sent to, the `Host` header on HTTP/1.1 and the URI's
/// authority on HTTP/2, compared without regard to case; a host not
/// listed has no origin.
#[test]
fn listed_origins_answer_the_requests_own_host() {
    let config = DeviceKeyConfig::new("https://unused.example")
        .with_origins(["https://acme.example", "https://beta.example:8443"]);
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(config.origin(), None);
    let cases = [
        (
            request(Some("acme.example"), None),
            Some("https://acme.example"),
        ),
        (
            request(Some("ACME.example"), None),
            Some("https://acme.example"),
        ),
        (
            request(None, Some("beta.example:8443")),
            Some("https://beta.example:8443"),
        ),
        (request(Some("beta.example"), None), None),
        (request(Some("evil.example"), None), None),
        (request(None, None), None),
    ];
    for (request, expected) in cases {
        assert_eq!(
            origin(&config, &request).as_deref(),
            expected,
            "{request:?}"
        );
    }
}

#[test]
fn listed_origins_are_checked() {
    let empty: [&str; 0] = [];
    let refused = |config: DeviceKeyConfig| config.validate().err().map(|e| e.setting);
    assert_eq!(
        refused(DeviceKeyConfig::new("https://a.example").with_origins(empty)),
        Some("origins")
    );
    assert_eq!(
        refused(
            DeviceKeyConfig::new("https://a.example")
                .with_origins(["https://a.example", "http://b.example"])
        ),
        Some("origins")
    );
}

/// A function of the request decides, matching the host's name and its
/// port as the documented function does; an `http` answer under a
/// configuration that serves https alone is no origin.
#[test]
fn a_resolver_decides_and_its_answers_are_checked() {
    let config = DeviceKeyConfig::new("https://unused.example").with_origin_fn(|head| {
        let host = head.host()?;
        match (host.name(), host.port()) {
            ("acme.example", None | Some(443)) => Some(KeyOrigin::https(&host)),
            ("plain.example", _) => Some(KeyOrigin::http(&host)),
            _ => None,
        }
    });
    assert_eq!(config.validate(), Ok(()));
    for host in ["acme.example", "acme.example:443", "ACME.example:443"] {
        assert_eq!(
            origin(&config, &request(Some(host), None)).as_deref(),
            Some("https://acme.example"),
            "{host}"
        );
    }
    for host in ["acme.example:9999", "plain.example", "other.example"] {
        assert_eq!(origin(&config, &request(Some(host), None)), None, "{host}");
    }
    assert!(format!("{config:?}").contains("Resolved(..)"));
}

/// A written port is the origin's own: the default one is matched with and
/// without it, any other only with it.
#[test]
fn a_listed_origin_is_matched_at_its_own_port() {
    let config = DeviceKeyConfig::new("https://unused.example")
        .with_origins(["https://acme.example:443", "https://beta.example:8443"]);
    assert_eq!(config.validate(), Ok(()));
    for (host, expected) in [
        ("acme.example", Some("https://acme.example")),
        ("acme.example:443", Some("https://acme.example")),
        ("beta.example:8443", Some("https://beta.example:8443")),
        ("beta.example", None),
        ("beta.example:443", None),
    ] {
        assert_eq!(
            origin(&config, &request(Some(host), None)).as_deref(),
            expected,
            "{host}"
        );
    }
}

#[test]
fn a_key_origin_reads_as_its_serialization() {
    let host = RequestHost::parse("ACME.example:443").expect("a host");
    assert_eq!(KeyOrigin::https(&host).as_str(), "https://acme.example");
    assert_eq!(KeyOrigin::http(&host).as_str(), "http://acme.example:443");
}

/// Configured origins are held normalised, and matched by any spelling
/// a client's URL serializer writes for them.
#[test]
fn configured_origins_are_held_normalised() {
    assert_eq!(
        DeviceKeyConfig::new("https://ACME.example").origin(),
        Some("https://acme.example")
    );
    let one = DeviceKeyConfig::new("https://acme.example:443");
    assert_eq!(one.origin(), Some("https://acme.example"));
    let config = DeviceKeyConfig::new("https://unused.example")
        .with_origins(["https://ACME.example", "https://bücher.example"]);
    assert_eq!(config.validate(), Ok(()));
    for (host, expected) in [
        ("acme.example", Some("https://acme.example")),
        ("ACME.example:443", Some("https://acme.example")),
        (
            "xn--bcher-kva.example",
            Some("https://xn--bcher-kva.example"),
        ),
        (
            "XN--BCHER-KVA.example:443",
            Some("https://xn--bcher-kva.example"),
        ),
        ("acme.example:9999", None),
        ("%61cme.example", None),
    ] {
        assert_eq!(
            origin(&config, &request(Some(host), None)).as_deref(),
            expected,
            "{host}"
        );
    }
    let mut two_hosts = request(Some("acme.example"), None);
    two_hosts
        .headers_mut()
        .append(axum::http::header::HOST, "acme.example".parse().unwrap());
    assert_eq!(
        origin(&config, &two_hosts),
        None,
        "two Host values name none"
    );
    assert_eq!(
        origin(
            &config,
            &request(Some("acme.example"), Some("xn--bcher-kva.example"))
        ),
        None,
        "a Host and an authority naming two origins name none"
    );
}

#[test]
fn origins_that_do_not_parse_are_refused() {
    let refused = |config: DeviceKeyConfig| config.validate().err().map(|e| e.setting);
    assert_eq!(
        refused(
            DeviceKeyConfig::new("https://a.example").with_origins(["https://acme.example:99999"])
        ),
        Some("origins")
    );
    assert_eq!(
        refused(DeviceKeyConfig::new("https://a.example").with_origins(["https://a<b.example"])),
        Some("origins")
    );
    assert_eq!(
        refused(DeviceKeyConfig::new("https://acme.example:99999")),
        Some("origin")
    );
}

/// An `http` answer is no origin under a secure configuration, said
/// once, and is one under the configuration for local development.
#[test]
fn an_http_answer_needs_the_local_development_configuration() {
    let answer_http = |config: DeviceKeyConfig| {
        config.with_origin_fn(|head| head.host().map(|host| KeyOrigin::http(&host)))
    };
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let secure = answer_http(DeviceKeyConfig::new("https://unused.example"));
    for _ in 0..3 {
        assert_eq!(origin(&secure, &request(Some("acme.example"), None)), None);
    }
    let errors = capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .count();
    assert_eq!(errors, 1);
    let local = answer_http(DeviceKeyConfig::insecure_for_local_development(
        "http://unused.example",
    ));
    assert_eq!(
        origin(&local, &request(Some("acme.example"), None)).as_deref(),
        Some("http://acme.example")
    );
}

/// An origin made from a request's host reads back as its ASCII
/// serialization: the scheme, the host in lower case, and the port unless
/// it is the scheme's default.
#[test]
fn a_key_origin_reads_back_as_its_serialization() {
    let host = |text: &str| RequestHost::parse(text).unwrap();
    assert_eq!(
        KeyOrigin::https(&host("ACME.example:443")).as_str(),
        "https://acme.example"
    );
    assert_eq!(
        KeyOrigin::https(&host("acme.example:8443")).as_str(),
        "https://acme.example:8443"
    );
    assert_eq!(
        KeyOrigin::http(&host("acme.example:443")).as_str(),
        "http://acme.example:443"
    );
}

/// A listed origin on its scheme's default port, written or not, answers a
/// host with that port and one without; one on another port answers that
/// port alone, never the default one, which another service may serve.
#[test]
fn a_listed_origin_answers_the_default_port_only_when_it_is_its_own() {
    let config = DeviceKeyConfig::new("https://unused.example")
        .with_origins(["https://acme.example:443", "https://beta.example:8443"]);
    assert_eq!(config.validate(), Ok(()));
    for (host, expected) in [
        ("acme.example", Some("https://acme.example")),
        ("acme.example:443", Some("https://acme.example")),
        ("beta.example:8443", Some("https://beta.example:8443")),
        ("beta.example", None),
        ("beta.example:443", None),
    ] {
        assert_eq!(
            origin(&config, &request(Some(host), None)).as_deref(),
            expected,
            "{host}"
        );
    }
}
