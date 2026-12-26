//! Tests for the trusted-proxy walk in [`super`], the reasons it keeps
//! when it names no client, and the address extractor.

use super::*;

/// The walk with a peer that is known, which is most of this file.
///
/// `TrustedProxies::resolve` takes `Option<IpAddr>` because a unix
/// socket has no peer. Where there is one the answer is always `Some`,
/// and the `expect` pins that: a `None` here would mean the method lost
/// an address it was handed.
fn ip_from_headers_trusted(
    headers: &axum::http::HeaderMap,
    peer: std::net::IpAddr,
    trusted: &TrustedProxies,
) -> std::net::IpAddr {
    trusted
        .resolve(headers, Some(peer))
        .map(|(ip, _)| ip)
        .expect("a known peer always resolves to an address")
}
use axum::http::HeaderMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn trusted_proxies_loopback_only_contains_v4_and_v6_loopback() {
    let trusted = TrustedProxies::loopback_only();
    assert!(trusted.trusts_hop(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(trusted.trusts_hop(IpAddr::V6(Ipv6Addr::LOCALHOST)));
}

#[test]
fn trusted_proxies_rejects_unrelated_peer() {
    let trusted = TrustedProxies::loopback_only();
    assert!(!trusted.trusts_hop(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))));
}

#[test]
fn trusted_proxies_empty_set_trusts_nothing() {
    let trusted = TrustedProxies::new([]);
    assert!(!trusted.trusts_hop(IpAddr::V4(Ipv4Addr::LOCALHOST)));
}

// ── CIDR trust ──────────────────────────────────────────────────────────

#[test]
fn trusted_proxies_matches_inside_a_v4_cidr_and_rejects_outside() {
    let trusted = TrustedProxies::from_cidrs(["10.0.0.0/8"]).expect("valid CIDR");
    assert!(trusted.trusts_hop("10.0.0.1".parse().unwrap()));
    assert!(trusted.trusts_hop("10.255.255.254".parse().unwrap()));
    assert!(!trusted.trusts_hop("11.0.0.1".parse().unwrap()));
    assert!(!trusted.trusts_hop("9.255.255.255".parse().unwrap()));
}

#[test]
fn trusted_proxies_cidr_respects_the_prefix_boundary() {
    // /31 is two addresses: .2 and .3. Pin both edges so an off-by-one
    // in the shift cannot pass.
    let trusted = TrustedProxies::from_cidrs(["192.0.2.2/31"]).expect("valid CIDR");
    assert!(trusted.trusts_hop("192.0.2.2".parse().unwrap()));
    assert!(trusted.trusts_hop("192.0.2.3".parse().unwrap()));
    assert!(!trusted.trusts_hop("192.0.2.1".parse().unwrap()));
    assert!(!trusted.trusts_hop("192.0.2.4".parse().unwrap()));
}

#[test]
fn trusted_proxies_cidr_prefix_zero_matches_the_whole_family() {
    // Shifting by the full width is undefined, so /0 takes its own path.
    let v4 = TrustedProxies::from_cidrs(["0.0.0.0/0"]).expect("valid CIDR");
    assert!(v4.trusts_hop("203.0.113.9".parse().unwrap()));
    assert!(
        !v4.trusts_hop("2001:db8::1".parse().unwrap()),
        "family must not cross"
    );

    let v6 = TrustedProxies::from_cidrs(["::/0"]).expect("valid CIDR");
    assert!(v6.trusts_hop("2001:db8::1".parse().unwrap()));
    assert!(
        !v6.trusts_hop("203.0.113.9".parse().unwrap()),
        "family must not cross"
    );
}

#[test]
fn trusted_proxies_matches_a_v6_cidr() {
    let trusted = TrustedProxies::from_cidrs(["2001:db8::/32"]).expect("valid CIDR");
    assert!(trusted.trusts_hop("2001:db8::1".parse().unwrap()));
    assert!(trusted.trusts_hop("2001:db8:ffff::1".parse().unwrap()));
    assert!(!trusted.trusts_hop("2001:db9::1".parse().unwrap()));
}

#[test]
fn trusted_proxies_composes_exact_addresses_with_ranges() {
    let trusted = TrustedProxies::new(["203.0.113.9".parse().unwrap()])
        .with_cidrs(["10.0.0.0/8"])
        .expect("valid CIDR");
    assert!(trusted.trusts_hop("203.0.113.9".parse().unwrap()));
    assert!(trusted.trusts_hop("10.1.2.3".parse().unwrap()));
    assert!(!trusted.trusts_hop("198.51.100.1".parse().unwrap()));
}

#[test]
fn cidr_parse_rejects_malformed_specs() {
    assert!(matches!(
        TrustedProxies::from_cidrs(["10.0.0.0"]),
        Err(CidrParseError::MissingPrefix(_))
    ));
    assert!(matches!(
        TrustedProxies::from_cidrs(["not-an-ip/8"]),
        Err(CidrParseError::Address(_))
    ));
    assert!(matches!(
        TrustedProxies::from_cidrs(["10.0.0.0/x"]),
        Err(CidrParseError::Prefix(_))
    ));
    // 33 bits of prefix on a 32-bit family would silently match nothing.
    assert!(matches!(
        TrustedProxies::from_cidrs(["10.0.0.0/33"]),
        Err(CidrParseError::Prefix(_))
    ));
}

// ── Forwarded-header extraction ─────────────────────────────────────────

fn xff(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("X-Forwarded-For", value.parse().unwrap());
    headers
}

fn proxy() -> IpAddr {
    "10.0.0.1".parse().unwrap()
}

fn trusted_proxy_set() -> TrustedProxies {
    TrustedProxies::from_cidrs(["10.0.0.0/8"]).expect("valid CIDR")
}

#[test]
fn untrusted_peer_ignores_forwarded_headers_entirely() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    let got = ip_from_headers_trusted(&xff("198.51.100.1"), peer, &trusted_proxy_set());
    assert_eq!(
        got, peer,
        "a peer we do not trust cannot name its own address"
    );
}

#[test]
fn client_prepended_forwarded_entry_does_not_win() {
    // The attack: the client sends its own X-Forwarded-For and the proxy
    // faithfully appends the address it saw. Taking the leftmost entry
    // returns the attacker's choice even though the proxy behaved.
    let got = ip_from_headers_trusted(
        &xff("192.0.2.5, 203.0.113.9"),
        proxy(),
        &trusted_proxy_set(),
    );
    assert_eq!(
        got,
        "203.0.113.9".parse::<IpAddr>().unwrap(),
        "must take the rightmost untrusted entry, not the client-supplied one"
    );
}

#[test]
fn walks_back_past_a_chain_of_trusted_hops() {
    // lb -> cdn -> app, both inside 10/8: the client is the first entry
    // from the right that is not one of ours.
    let got = ip_from_headers_trusted(
        &xff("192.0.2.5, 203.0.113.9, 10.0.0.7, 10.0.0.8"),
        proxy(),
        &trusted_proxy_set(),
    );
    assert_eq!(got, "203.0.113.9".parse::<IpAddr>().unwrap());
}

#[test]
fn all_entries_trusted_means_the_request_started_inside() {
    let got = ip_from_headers_trusted(&xff("10.0.0.7, 10.0.0.8"), proxy(), &trusted_proxy_set());
    assert_eq!(got, proxy());
}

#[test]
fn malformed_entry_stops_the_walk_rather_than_trusting_past_it() {
    // Once one hop's contribution cannot be parsed, which hop wrote what
    // is unknowable, so nothing further left may be believed.
    let got = ip_from_headers_trusted(
        &xff("203.0.113.9, junk, 10.0.0.8"),
        proxy(),
        &trusted_proxy_set(),
    );
    assert_eq!(got, proxy());
}

#[test]
fn forwarded_for_beats_a_forged_real_ip() {
    // A proxy that appends X-Forwarded-For but does not strip a
    // client-supplied X-Real-IP must not let the latter win, even where
    // the operator has said the proxy overwrites it.
    let mut headers = xff("203.0.113.9");
    headers.insert("X-Real-IP", "192.0.2.5".parse().unwrap());
    let trusted = trusted_proxy_set().proxy_overwrites_real_ip();
    let got = ip_from_headers_trusted(&headers, proxy(), &trusted);
    assert_eq!(got, "203.0.113.9".parse::<IpAddr>().unwrap());
}

#[test]
fn real_ip_is_not_read_without_the_operator_assertion() {
    // The default, and the case that matters: a trusted peer that sets
    // neither forwarded header leaves `X-Real-IP` entirely in the
    // caller's hands. Believing it would hand an attacker the audit
    // address, the rate-limit bucket and the tenant IP policy in one
    // header they can rotate per request. Caddy is such a proxy: it never
    // sets `X-Real-IP` at all.
    let mut headers = HeaderMap::new();
    headers.insert("X-Real-IP", "203.0.113.9".parse().unwrap());
    let got = ip_from_headers_trusted(&headers, proxy(), &trusted_proxy_set());
    assert_eq!(
        got,
        proxy(),
        "an unasserted X-Real-IP must lose to the peer"
    );
}

#[test]
fn real_ip_is_read_where_the_operator_asserts_the_proxy_overwrites_it() {
    // nginx with `proxy_set_header X-Real-IP $remote_addr`, where the
    // value cannot be caller-supplied because the proxy replaces it.
    let mut headers = HeaderMap::new();
    headers.insert("X-Real-IP", "203.0.113.9".parse().unwrap());
    let trusted = trusted_proxy_set().proxy_overwrites_real_ip();
    let got = ip_from_headers_trusted(&headers, proxy(), &trusted);
    assert_eq!(got, "203.0.113.9".parse::<IpAddr>().unwrap());
}

#[test]
fn no_forwarded_headers_yields_the_peer() {
    let got = ip_from_headers_trusted(&HeaderMap::new(), proxy(), &trusted_proxy_set());
    assert_eq!(got, proxy());
}

#[test]
fn second_forwarded_for_line_cannot_hide_the_real_client() {
    // The bypass this walk would otherwise have. A client sends its own
    // `X-Forwarded-For`; the proxy adds a *separate* field line instead of
    // appending to the existing one. `HeaderMap::get` returns only the
    // first line, so a walk over it alone sees nothing but forged entries
    // and hands back whatever the attacker chose.
    let mut headers = axum::http::HeaderMap::new();
    headers.append("X-Forwarded-For", "9.9.9.9".parse().unwrap()); // client-supplied
    headers.append("X-Forwarded-For", "203.0.113.7".parse().unwrap()); // proxy-appended

    let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
    let trusted = TrustedProxies::new([proxy]);

    assert_eq!(
        ip_from_headers_trusted(&headers, proxy, &trusted),
        "203.0.113.7".parse::<std::net::IpAddr>().unwrap(),
        "the rightmost untrusted entry across ALL field lines is the client"
    );
}

#[test]
fn repeated_real_ip_lines_are_not_believed() {
    // Two lines means something appended rather than overwrote, so the
    // first is whatever the client sent. Fall back to the peer.
    let mut headers = axum::http::HeaderMap::new();
    headers.append("X-Real-IP", "9.9.9.9".parse().unwrap());
    headers.append("X-Real-IP", "203.0.113.7".parse().unwrap());

    let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
    let trusted = TrustedProxies::new([proxy]).proxy_overwrites_real_ip();

    assert_eq!(
        ip_from_headers_trusted(&headers, proxy, &trusted),
        proxy,
        "an ambiguous X-Real-IP must not be trusted even where the \
         operator asserted the proxy overwrites it"
    );
}

#[test]
fn the_real_ip_assertion_survives_composition() {
    // `with_cidrs` rebuilds the set, and dropping the flag there would
    // quietly change what a configured deployment believes.
    let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
    let trusted = TrustedProxies::new([proxy])
        .proxy_overwrites_real_ip()
        .with_cidrs(["192.0.2.0/24"])
        .expect("valid cidr");

    let mut headers = axum::http::HeaderMap::new();
    headers.insert("X-Real-IP", "203.0.113.7".parse().unwrap());

    assert_eq!(
        ip_from_headers_trusted(&headers, proxy, &trusted),
        "203.0.113.7".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
fn cidr_with_host_bits_is_rejected_not_widened() {
    // `10.0.0.5/8` reads like one host and means sixteen million. In a
    // list that decides whose headers are believed, that must not parse.
    let err = TrustedProxies::from_cidrs(["10.0.0.5/8"]).unwrap_err();
    assert!(
        matches!(err, CidrParseError::HostBitsSet(_)),
        "expected HostBitsSet, got {err:?}"
    );

    assert!(TrustedProxies::from_cidrs(["2001:db8::1/32"]).is_err());

    // The two unambiguous spellings both parse.
    assert!(TrustedProxies::from_cidrs(["10.0.0.0/8"]).is_ok());
    assert!(TrustedProxies::from_cidrs(["10.0.0.5/32"]).is_ok());
    assert!(TrustedProxies::from_cidrs(["2001:db8::/32"]).is_ok());
    assert!(TrustedProxies::from_cidrs(["::/0"]).is_ok());
}

// ── The extractor ────────────────────────────────────────────────────────────
//
// The walk itself is covered above. These cover what reaches a handler:
// the address the edge left on the request, and the defensive answer
// where it left none.

mod extractor {
    use super::super::*;
    use crate::stack::{Sessionless, Stacked};
    use axum::body::Body;
    use axum::http::Request;

    fn parts(resolved: Option<Resolved>) -> axum::http::request::Parts {
        let mut req = Request::builder()
            .header("X-Real-IP", "8.8.8.8")
            .header("X-Forwarded-For", "8.8.4.4")
            .body(Body::empty())
            .unwrap();
        if let Some(resolved) = resolved {
            req.extensions_mut().insert(resolved);
        }
        req.into_parts().0
    }

    fn state() -> Stacked<Sessionless> {
        Stacked::new(())
    }

    /// What the edge left in the request is what the handler reads, with
    /// its source; the headers are not consulted.
    #[tokio::test]
    async fn the_edge_s_answer_reaches_the_handler() {
        let ip: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        let grouping = Ipv6Grouping::new(56).unwrap();
        let mut p = parts(Some(Resolved {
            ip,
            source: Source::Forwarded,
            grouping,
        }));
        let address = ClientAddress::from_request_parts(&mut p, &state())
            .await
            .unwrap();
        assert_eq!(address.ip(), ip);
        assert_eq!(address.source(), Source::Forwarded);
        assert_eq!(address.ipv6_grouping(), grouping);
    }

    /// A request the edge did not serve carries no answer, and the reader
    /// answers 500 with an error naming the edge, never an address from a
    /// header.
    #[tokio::test]
    async fn a_request_without_the_edge_s_answer_is_a_server_error() {
        use axess_testing::mock_tracing::TracingCapture;
        let capture = TracingCapture::install();
        let mut p = parts(None);
        let refused = ClientAddress::from_request_parts(&mut p, &state()).await;
        assert_eq!(refused, Err(StatusCode::INTERNAL_SERVER_ERROR));
        let errors: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|e| e.level == tracing::Level::ERROR)
            .collect();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].message.contains("edge"), "{}", errors[0]);
    }

    /// `resolve` ignores an untrusted peer's headers, so one caller
    /// rotating `X-Real-IP` resolves to one address rather than many.
    #[tokio::test]
    async fn rotating_a_forged_header_does_not_move_the_answer() {
        let trusted = TrustedProxies::loopback_only();
        let peer: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("X-Real-IP", "8.8.8.8".parse().unwrap());
        let first = trusted.resolve(&headers, Some(peer)).unwrap();
        headers.insert("X-Real-IP", "9.9.9.9".parse().unwrap());
        let second = trusted.resolve(&headers, Some(peer)).unwrap();
        assert_eq!(first, (peer, Source::Peer));
        assert_eq!(first, second);
    }
}

// ── Peer trust and chain trust are different questions ───────────────────────
//
// An address set answers both only while the proxies are enumerable. On a
// platform whose ingress has no address you can pin, the operator can still
// say something true and checkable: nothing reaches this process except
// through my infrastructure.

mod private_transport {
    use super::super::*;
    use axum::http::HeaderMap;

    fn xff(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("X-Forwarded-For", value.parse().unwrap());
        h
    }

    /// An unpinnable ingress appended the real client on the right, and
    /// nothing in the chain is vouched for, so the rightmost entry is the
    /// answer rather than the peer.
    #[test]
    fn rightmost_entry_wins_when_the_peer_cannot_be_named() {
        let trusted = TrustedProxies::private_transport();
        let peer: std::net::IpAddr = "100.64.3.9".parse().unwrap(); // platform NAT
        let headers = xff("8.8.8.8, 198.51.100.7");
        assert_eq!(
            trusted
                .resolve(&headers, Some(peer))
                .map(|(ip, _)| ip)
                .unwrap(),
            "198.51.100.7".parse::<std::net::IpAddr>().unwrap(),
            "the ingress appends the client last; a prepended entry must not win"
        );
    }

    /// Trusting every peer is not the same as trusting every hop. An
    /// address set that trusted both would walk the whole chain and fall
    /// back to the peer: the degenerate answer.
    #[test]
    fn trusting_the_peer_does_not_trust_the_chain() {
        let trusted = TrustedProxies::private_transport();
        let peer: std::net::IpAddr = "100.64.3.9".parse().unwrap();
        assert!(trusted.trusts_peer(peer));
        assert!(!trusted.trusts_hop(peer));
        assert!(!trusted.trusts_hop("198.51.100.7".parse().unwrap()));
    }

    /// A named hop in front of the unpinnable one composes: the walk steps
    /// past the CDN and returns the entry before it.
    #[test]
    fn a_named_hop_composes_with_an_unnamed_peer() {
        let trusted = TrustedProxies::private_transport()
            .with_cidrs(["203.0.113.0/24"])
            .expect("valid cidr");
        let peer: std::net::IpAddr = "100.64.3.9".parse().unwrap();
        let headers = xff("8.8.8.8, 198.51.100.7, 203.0.113.5");
        assert_eq!(
            trusted
                .resolve(&headers, Some(peer))
                .map(|(ip, _)| ip)
                .unwrap(),
            "198.51.100.7".parse::<std::net::IpAddr>().unwrap(),
        );
    }

    /// With no forwarded header there is nothing to read, and the peer is
    /// the only address there is.
    #[test]
    fn no_chain_means_the_peer() {
        let trusted = TrustedProxies::private_transport();
        let peer: std::net::IpAddr = "100.64.3.9".parse().unwrap();
        assert_eq!(
            trusted
                .resolve(&HeaderMap::new(), Some(peer))
                .map(|(ip, _)| ip)
                .unwrap(),
            peer
        );
    }

    /// An enumerated set refuses a peer it does not know: trusting every
    /// peer is opt-in.
    #[test]
    fn enumerated_sets_are_unaffected() {
        let trusted = TrustedProxies::loopback_only();
        let peer: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert!(!trusted.trusts_peer(peer));
        assert_eq!(
            trusted
                .resolve(&xff("8.8.8.8"), Some(peer))
                .map(|(ip, _)| ip)
                .unwrap(),
            peer
        );
    }
}

// ── Transports with no peer address ──────────────────────────────────────────
//
// A unix-domain socket has no IP peer, so an address set has nothing to
// match. It is also the strongest form of the private-transport premise:
// the socket is reachable through the filesystem and not the network, so
// "nothing reaches this process except through my infrastructure" is
// enforced by the transport rather than asserted by the operator.

mod no_peer {
    use super::super::*;
    use axum::http::HeaderMap;

    fn xff(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("X-Forwarded-For", value.parse().unwrap());
        h
    }

    #[test]
    fn private_transport_resolves_without_a_peer() {
        let trusted = TrustedProxies::private_transport();
        assert_eq!(
            trusted
                .resolve(&xff("8.8.8.8, 198.51.100.7"), None)
                .map(|(ip, _)| ip),
            Some("198.51.100.7".parse().unwrap()),
        );
    }

    /// An address set cannot be compared against a peer that does not
    /// exist, so there is nothing checkable and the answer is no address.
    /// Believing the header here is the forgery the module prevents.
    #[test]
    fn an_address_set_without_a_peer_yields_nothing() {
        let trusted = TrustedProxies::loopback_only();
        assert_eq!(
            trusted
                .resolve(&xff("8.8.8.8, 198.51.100.7"), None)
                .map(|(ip, _)| ip),
            None,
        );
    }

    #[test]
    fn no_peer_and_no_chain_yields_nothing() {
        let trusted = TrustedProxies::private_transport();
        assert_eq!(
            trusted.resolve(&HeaderMap::new(), None).map(|(ip, _)| ip),
            None
        );
    }

    /// With a peer present the answer is exactly what the peer-taking
    /// function gives, so the two entry points cannot drift.
    #[test]
    fn with_a_peer_it_agrees_with_the_peer_taking_form() {
        let trusted = TrustedProxies::loopback_only();
        let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let headers = xff("8.8.8.8, 198.51.100.7");
        assert_eq!(
            trusted.resolve(&headers, Some(peer)).map(|(ip, _)| ip),
            Some("198.51.100.7".parse().unwrap()),
        );
    }
}

// ── Provenance ───────────────────────────────────────────────────────────────
//
// The address alone does not say what it is worth: a trusted set that does
// not name the proxy in front puts everyone behind it on one address, and
// only the source says so.

mod provenance {
    use super::super::*;
    use axum::http::HeaderMap;

    fn xff(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("X-Forwarded-For", value.parse().unwrap());
        h
    }

    /// The deployment has a proxy but has not named it, so the peer wins
    /// and every caller behind that proxy shares one address. `Peer` where
    /// `Forwarded` was expected is what says so.
    #[test]
    fn an_unnamed_proxy_reports_peer_not_forwarded() {
        let trusted = TrustedProxies::default();
        let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let got = trusted.resolve(&xff("198.51.100.7"), Some(proxy));
        assert_eq!(got, Some((proxy, Source::Peer)));
    }

    /// The same request with the proxy named.
    #[test]
    fn a_named_proxy_reports_forwarded() {
        let trusted = TrustedProxies::from_cidrs(["10.0.0.0/8"]).unwrap();
        let proxy: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let got = trusted.resolve(&xff("198.51.100.7"), Some(proxy));
        assert_eq!(
            got,
            Some(("198.51.100.7".parse().unwrap(), Source::Forwarded))
        );
    }

    /// A trusted peer with an empty chain began the request itself, so the
    /// answer is the peer and the provenance says so rather than claiming
    /// a forwarded entry that was never there.
    #[test]
    fn a_trusted_peer_with_no_chain_reports_peer() {
        let trusted = TrustedProxies::loopback_only();
        let peer: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let got = trusted.resolve(&HeaderMap::new(), Some(peer));
        assert_eq!(got, Some((peer, Source::Peer)));
    }
}

// ── Why no client is named ───────────────────────────────────────────────────
//
// On a connection with no peer the walk is the only source, and the edge's
// 400 names why it found nobody. Each reason has its own fixed sentence,
// and none holds what the request sent.

mod reasons {
    use super::super::*;
    use axum::http::{HeaderMap, HeaderValue};

    fn headers(lines: &[(&'static str, &[u8])]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in lines {
            h.append(*name, HeaderValue::from_bytes(value).unwrap());
        }
        h
    }

    fn why(trusted: &TrustedProxies, lines: &[(&'static str, &[u8])]) -> NoAddress {
        trusted
            .resolve_or_why(&headers(lines), None)
            .expect_err("no client is named")
    }

    #[test]
    fn each_miss_keeps_its_reason() {
        let plain = TrustedProxies::private_transport();
        let real_ip = TrustedProxies::private_transport().proxy_overwrites_real_ip();
        let hops = TrustedProxies::private_transport()
            .with_cidrs(["10.0.0.0/8"])
            .unwrap();
        assert_eq!(why(&plain, &[]), NoAddress::NoForwardedFor);
        assert_eq!(
            why(&plain, &[("X-Real-IP", b"203.0.113.9")]),
            NoAddress::NoForwardedFor,
            "X-Real-IP is not read without the operator's assertion"
        );
        assert_eq!(why(&real_ip, &[]), NoAddress::NeitherHeader);
        assert_eq!(
            why(&plain, &[("X-Forwarded-For", b"\xff")]),
            NoAddress::UnreadableChain
        );
        assert_eq!(
            why(&plain, &[("X-Forwarded-For", b"not-an-address")]),
            NoAddress::UnreadableChain
        );
        assert_eq!(
            why(&hops, &[("X-Forwarded-For", b"10.0.0.1, 10.0.0.2")]),
            NoAddress::OnlyTrustedHops
        );
        assert_eq!(
            why(
                &real_ip,
                &[
                    ("X-Real-IP", b"203.0.113.9"),
                    ("X-Real-IP", b"198.51.100.7")
                ]
            ),
            NoAddress::RealIpNotOne
        );
        assert_eq!(
            why(&real_ip, &[("X-Real-IP", b"somewhere")]),
            NoAddress::RealIpNotOne
        );
        assert_eq!(
            why(
                &TrustedProxies::loopback_only(),
                &[("X-Forwarded-For", b"203.0.113.9")]
            ),
            NoAddress::NoPeer,
            "an address set has no peer to check the chain against"
        );
    }

    /// Each reason is its own sentence, and none echoes a header value.
    #[test]
    fn each_reason_has_its_own_sentence() {
        let all = [
            NoAddress::NoForwardedFor,
            NoAddress::NeitherHeader,
            NoAddress::UnreadableChain,
            NoAddress::OnlyTrustedHops,
            NoAddress::RealIpNotOne,
            NoAddress::NoPeer,
            NoAddress::SuppliedNone,
        ];
        let bodies: std::collections::HashSet<_> = all.iter().map(|why| why.body()).collect();
        assert_eq!(bodies.len(), all.len());
        let reasons: std::collections::HashSet<_> = all.iter().map(|why| why.as_str()).collect();
        assert_eq!(reasons.len(), all.len());
        for why in all {
            assert!(why.body().starts_with("no client address: "), "{why:?}");
        }
        assert_eq!(
            NoAddress::NoForwardedFor.body(),
            "no client address: the proxy did not set X-Forwarded-For"
        );
    }
}

/// A dual-stack listener reports an IPv4 peer as an IPv4-mapped IPv6
/// address. It must match the IPv4 proxy entry, as a peer and as a hop in the
/// chain, and the client it yields is the IPv4 form.
#[test]
fn ipv4_mapped_addresses_match_ipv4_entries_everywhere() {
    let trusted = TrustedProxies::from_cidrs(["10.0.0.0/8"]).unwrap();
    let mapped_peer: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
    assert!(trusted.trusts_peer(mapped_peer));
    assert!(trusted.trusts_hop(mapped_peer));

    let exact = TrustedProxies::new(["192.0.2.7".parse::<IpAddr>().unwrap()]);
    assert!(exact.trusts_hop("::ffff:192.0.2.7".parse().unwrap()));

    let mut headers = HeaderMap::new();
    headers.insert(
        "X-Forwarded-For",
        "::ffff:203.0.113.9, ::ffff:10.0.0.2".parse().unwrap(),
    );
    let client = ip_from_headers_trusted(&headers, mapped_peer, &trusted);
    assert_eq!(client, "203.0.113.9".parse::<IpAddr>().unwrap());
}

/// An allow-list written in IPv4-mapped form (`::ffff:10.0.0.0/104`) names
/// the same proxies as `10.0.0.0/8`: it must trust the IPv4 peer, and the
/// mapped peer a dual-stack listener reports, as the IPv4 spelling does.
#[test]
fn ipv4_mapped_cidr_entries_trust_the_ipv4_proxies_they_name() {
    let mapped = TrustedProxies::from_cidrs(["::ffff:10.0.0.0/104"]).unwrap();
    let v4_peer: IpAddr = "10.1.2.3".parse().unwrap();
    let mapped_peer: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
    assert!(
        mapped.trusts_peer(v4_peer),
        "IPv4 peer inside the mapped block"
    );
    assert!(
        mapped.trusts_hop(mapped_peer),
        "mapped peer inside the mapped block"
    );
    assert!(!mapped.trusts_peer("11.0.0.1".parse().unwrap()));
    assert!(
        !mapped.trusts_peer("2001:db8::1".parse().unwrap()),
        "a native IPv6 address is outside a mapped block"
    );

    let composed = TrustedProxies::loopback_only()
        .with_cidrs(["::ffff:192.0.2.0/120"])
        .unwrap();
    assert!(composed.trusts_hop("192.0.2.9".parse().unwrap()));

    let headers = xff("203.0.113.9, 10.0.0.2");
    let client = ip_from_headers_trusted(&headers, v4_peer, &mapped);
    assert_eq!(client, "203.0.113.9".parse::<IpAddr>().unwrap());
}

#[test]
fn real_ip_is_canonicalised_like_every_other_source() {
    let mut headers = HeaderMap::new();
    headers.insert("X-Real-IP", "::ffff:203.0.113.9".parse().unwrap());
    let trusted = trusted_proxy_set().proxy_overwrites_real_ip();
    let got = ip_from_headers_trusted(&headers, proxy(), &trusted);
    assert_eq!(got, "203.0.113.9".parse::<IpAddr>().unwrap());
}

// ── Forwarded entries with a port or brackets ───────────────────────────

/// Proxies in the field write the peer's address as `ip:port`, `[v6]:port` or
/// `[v6]`. Each is the address it carries; none stops the walk and hands the
/// request to the proxy's own address.
#[test]
fn forwarded_entries_with_a_port_or_brackets_are_read_as_their_address() {
    let client: IpAddr = "203.0.113.9".parse().unwrap();
    let client_v6: IpAddr = "2001:db8::1".parse().unwrap();
    for (header, want) in [
        ("203.0.113.9:4711", client),
        ("192.0.2.5, 203.0.113.9:4711", client),
        ("203.0.113.9:4711, 10.0.0.8:1234", client),
        ("203.0.113.9, 10.0.0.8:1234", client),
        ("[2001:db8::1]:443", client_v6),
        ("[2001:db8::1]", client_v6),
        ("[2001:db8::1]:443, 10.0.0.8", client_v6),
        ("2001:db8::1", client_v6),
        ("[::ffff:203.0.113.9]:80", client),
    ] {
        let got = ip_from_headers_trusted(&xff(header), proxy(), &trusted_proxy_set());
        assert_eq!(got, want, "{header}");
    }
}

/// What still cannot be read stops the walk at the peer, as a junk entry does.
#[test]
fn forwarded_entries_that_are_not_an_address_still_stop_the_walk() {
    for header in [
        "203.0.113.9:99999",
        "203.0.113.9:",
        "[2001:db8::1",
        "2001:db8::1]:443",
        "[203.0.113.9]:80x",
        "203.0.113.9:80:80",
        "[2001:db8::1]junk",
        "",
    ] {
        let got = ip_from_headers_trusted(&xff(header), proxy(), &trusted_proxy_set());
        assert_eq!(got, proxy(), "{header:?}");
    }
}

/// A trusted proxy whose chain cannot be read is a deployment fault worth a
/// line in the log, without the entry in it (the entry is the client's).
#[test]
fn an_unreadable_chain_from_a_trusted_peer_is_warned_about_without_the_entry() {
    use axess_testing::mock_tracing::TracingCapture;
    let capture = TracingCapture::install();

    let got = ip_from_headers_trusted(
        &xff("203.0.113.9, level=INFO forged line"),
        proxy(),
        &trusted_proxy_set(),
    );

    assert_eq!(got, proxy());
    let warnings: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::WARN)
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].target.contains("client_address"),
        "{}",
        warnings[0]
    );
    assert!(!warnings[0].message.contains("forged"), "{}", warnings[0]);
}

#[test]
fn a_readable_chain_is_not_warned_about() {
    use axess_testing::mock_tracing::TracingCapture;
    let capture = TracingCapture::install();

    ip_from_headers_trusted(&xff("203.0.113.9:4711"), proxy(), &trusted_proxy_set());
    ip_from_headers_trusted(&xff("10.0.0.7, 10.0.0.8"), proxy(), &trusted_proxy_set());

    assert!(
        capture
            .events()
            .iter()
            .all(|e| e.level != tracing::Level::WARN),
        "{:?}",
        capture.events()
    );
}

/// A grouping keys a plain IPv6 address on its prefix of the grouping's
/// length, and leaves an IPv4 client, an address that carries one and an
/// address under the locally used NAT64 prefix as they are keyed under any
/// grouping.
#[test]
fn a_grouping_keys_a_plain_ipv6_address_on_its_prefix_alone() {
    let at = |bits| Ipv6Grouping::new(bits).expect("a grouping");
    let ip = |text: &str| -> IpAddr { text.parse().expect("an address") };
    let plain = ip("2001:db8:abcd:1234:5678::1");
    for (bits, network) in [
        (64, "2001:db8:abcd:1234::"),
        (56, "2001:db8:abcd:1200::"),
        (48, "2001:db8:abcd::"),
        (40, "2001:db8:ab00::"),
        (32, "2001:db8::"),
    ] {
        assert_eq!(at(bits).network(plain), ip(network), "/{bits}");
    }
    for (address, network) in [
        ("192.0.2.7", "192.0.2.7"),
        ("::ffff:192.0.2.7", "192.0.2.7"),
        ("64:ff9b::c000:207", "192.0.2.7"),
        ("2002:c000:207::1", "192.0.2.7"),
        ("64:ff9b:1:2::c000:207", "64:ff9b:1:2::c000:207"),
    ] {
        for bits in [32, 48, 64] {
            assert_eq!(
                at(bits).network(ip(address)),
                ip(network),
                "{address} /{bits}"
            );
        }
    }
}

/// The walk starts at the entry the proxy appended, so what a client wrote
/// to the left of it changes nothing, whatever its bytes are and whether
/// the proxy appended to the client's line or added one of its own: a
/// caller cannot choose to be taken for the proxy.
#[test]
fn a_client_s_unreadable_entry_does_not_hide_the_one_the_proxy_appended() {
    let client: IpAddr = "203.0.113.9".parse().unwrap();
    let chains: [&[&[u8]]; 3] = [
        &[b"junk, 203.0.113.9"],
        &[b"\xff, 203.0.113.9"],
        &[b"\xff", b"203.0.113.9"],
    ];
    for chain in chains {
        let mut headers = HeaderMap::new();
        for line in chain {
            headers.append(
                "X-Forwarded-For",
                axum::http::HeaderValue::from_bytes(line).unwrap(),
            );
        }
        assert_eq!(
            trusted_proxy_set().resolve(&headers, Some(proxy())),
            Some((client, Source::Forwarded)),
            "behind a proxy with an address: {headers:?}"
        );
        assert_eq!(
            TrustedProxies::private_transport().resolve(&headers, None),
            Some((client, Source::Forwarded)),
            "on a connection with no peer address: {headers:?}"
        );
    }
}
