// Fuzz `axess_core::request_target::RequestHost`, the one reader of the host
// a request names: the CSRF origin guards, the device-key origins and the
// login limit's tenant function decide on what it answers.
//
// Invariant: `parse` reads an authority exactly when it holds no user
// information, path, query, fragment or whitespace and `url` reads
// `https://<authority>/`, and then both say one host, one port and one
// origin. A host that was read, written again and read again is the same
// host, in capitals too, and two spellings of one authority, one as the
// request's target and one as its `Host` header, agree under `http` and
// `https`, where any other port or host beside it names no host at all.
#![no_main]

use axess_core::request_target::RequestHost;
use axum::http::uri::Scheme;
use axum::http::{HeaderMap, HeaderValue, Uri, header};
use libfuzzer_sys::fuzz_target;
use url::Url;

/// What no authority may hold: `url` would read past it, or drop it.
fn is_refused_byte(b: u8) -> bool {
    b.is_ascii_control() || b == b' ' || b"@/?#\\".contains(&b)
}

fn headers(hosts: &[&str]) -> Option<HeaderMap> {
    let mut map = HeaderMap::new();
    for host in hosts {
        map.append(header::HOST, HeaderValue::from_str(host).ok()?);
    }
    Some(map)
}

/// Holds `host`, as a request of `scheme` names it, to one answer: in the
/// target's authority, in the header, or in both, the port left out or
/// written where it is the scheme's own.
fn names_one_host(host: &RequestHost, scheme: &Scheme, default: u16) {
    let name = host.name();
    let port = host.port().unwrap_or(default);
    let mut spellings = vec![format!("{name}:{port}")];
    if port == default {
        spellings.push(name.to_owned());
    }
    let path = Uri::from_static("/");
    for written in &spellings {
        let (Ok(target), Some(one)) = (
            format!("{scheme}://{written}/").parse::<Uri>(),
            headers(&[written]),
        ) else {
            return;
        };
        let alone = RequestHost::from_target(&path, &one).expect("one host");
        assert_eq!(
            (alone.name(), alone.port().unwrap_or(default)),
            (name, port)
        );
        for beside in &spellings {
            let beside = headers(&[beside]).expect("a spelling is a header value");
            let both = RequestHost::from_target(&target, &beside).expect("one host, named twice");
            assert_eq!((both.name(), both.port().unwrap_or(default)), (name, port));
        }
        let twice = headers(&[written, written]).expect("the header was built once");
        assert_eq!(RequestHost::from_target(&path, &twice), None);
        for other in [format!("{name}:{}", port ^ 1), "other.invalid".to_owned()] {
            if name == other {
                continue;
            }
            let beside = headers(&[&other]).expect("a host's name is a header value");
            assert_eq!(
                RequestHost::from_target(&target, &beside),
                None,
                "{written:?} beside {other:?}"
            );
        }
    }
}

fuzz_target!(|authority: &str| {
    let read = RequestHost::parse(authority);
    let reference = (!authority.is_empty() && !authority.bytes().any(is_refused_byte))
        .then(|| Url::parse(&format!("https://{authority}/")).ok())
        .flatten();
    assert_eq!(read.is_some(), reference.is_some(), "{authority:?}");
    let (Some(host), Some(url)) = (read, reference) else {
        return;
    };
    assert_eq!(Some(host.name()), url.host_str(), "{authority:?}");
    assert_eq!(
        host.port().unwrap_or(443),
        url.port_or_known_default().expect("https has a port"),
        "{authority:?}"
    );
    for (scheme, default) in [(Scheme::HTTPS, 443), (Scheme::HTTP, 80)] {
        let url = Url::parse(&format!("{scheme}://{authority}/")).expect("either scheme reads it");
        let origin = url.origin().ascii_serialization();
        assert_eq!(host.origin(&scheme), origin, "{authority:?}");
        names_one_host(&host, &scheme, default);
    }

    // What was read, written again.
    let written = match host.port() {
        Some(port) => format!("{}:{port}", host.name()),
        None => host.name().to_owned(),
    };
    assert_eq!(RequestHost::parse(&written).as_ref(), Some(&host));
    assert_eq!(
        RequestHost::parse(&written.to_ascii_uppercase()).as_ref(),
        Some(&host),
        "{written:?} in capitals"
    );
});
