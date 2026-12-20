//! `tests`: the unit tests of `fingerprint.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;
use axum::http::HeaderValue;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// The headers of a request with `ua` as its `User-Agent` and `al` as its
/// `Accept-Language`.
fn parts(ua: Option<&str>, al: Option<&str>) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(v) = ua {
        headers.insert(header::USER_AGENT, HeaderValue::from_str(v).unwrap());
    }
    if let Some(v) = al {
        headers.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_str(v).unwrap());
    }
    headers
}

fn tenant() -> TenantId {
    crate::authn::ids::testing::tenant("tenant-1")
}

fn fixed_pepper() -> TenantPepperResolver {
    Arc::new(|t: &TenantId| {
        t.as_uuid();
        [42u8; 32]
    })
}

fn extractor() -> DefaultFingerprintExtractor {
    DefaultFingerprintExtractor::new(fixed_pepper())
}

/// Pin: same inputs → same hash. The whole point of the type.
#[test]
fn deterministic_on_same_inputs() {
    let ext = extractor();
    let r1 = parts(Some("Mozilla/5.0"), Some("en-CH;q=0.9,en;q=0.5"));
    let r2 = parts(Some("Mozilla/5.0"), Some("en-CH;q=0.9,en;q=0.5"));
    let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)));
    let f1 = ext
        .extract(&tenant(), &r1, ip, Ipv6Grouping::default())
        .unwrap();
    let f2 = ext
        .extract(&tenant(), &r2, ip, Ipv6Grouping::default())
        .unwrap();
    assert_eq!(f1, f2);
}

/// Pin: different UA → different hash.
#[test]
fn different_user_agents_yield_different_hashes() {
    let ext = extractor();
    let r1 = parts(Some("Mozilla/5.0 (Macintosh)"), None);
    let r2 = parts(Some("Mozilla/5.0 (Windows)"), None);
    let f1 = ext
        .extract(&tenant(), &r1, None, Ipv6Grouping::default())
        .unwrap();
    let f2 = ext
        .extract(&tenant(), &r2, None, Ipv6Grouping::default())
        .unwrap();
    assert_ne!(f1, f2);
}

/// Pin: missing UA → None (extractor refuses to fingerprint a
/// UA-less request, mirroring the threshold in
/// `session::binding::UserAgentBinding`).
#[test]
fn missing_ua_returns_none() {
    let ext = extractor();
    let r = parts(None, Some("en"));
    assert!(
        ext.extract(&tenant(), &r, None, Ipv6Grouping::default())
            .is_none()
    );
}

/// Pin: tenant scoping. Different tenants on the same request
/// produce different hashes (cross-tenant correlation defence).
#[test]
fn different_tenants_yield_different_hashes() {
    let pepper: TenantPepperResolver = Arc::new(|t: &TenantId| {
        // Trivial differentiation: hash the tenant id as the pepper.
        // Real deployments derive via HKDF.
        let mut k = [0u8; 32];
        for (i, b) in t.as_bytes().iter().copied().enumerate().take(32) {
            k[i] = b;
        }
        k
    });
    let ext = DefaultFingerprintExtractor::new(pepper);
    let r = parts(Some("Mozilla/5.0"), None);
    let ip = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let t1 = crate::authn::ids::testing::tenant("acme");
    let t2 = crate::authn::ids::testing::tenant("globex");
    let f1 = ext.extract(&t1, &r, ip, Ipv6Grouping::default()).unwrap();
    let f2 = ext.extract(&t2, &r, ip, Ipv6Grouping::default()).unwrap();
    assert_ne!(
        f1, f2,
        "same physical device under two tenants must hash differently"
    );
}

/// Pin: IPv4 truncation to /24. `10.0.0.42` and `10.0.0.7`
/// hash identically (both /24-mapped to `10.0.0.0`); but
/// `10.0.1.42` differs.
#[test]
fn ipv4_truncates_to_slash_24() {
    let ext = extractor();
    let r = parts(Some("Mozilla/5.0"), None);
    let f_a = ext
        .extract(
            &tenant(),
            &r,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42))),
            Ipv6Grouping::default(),
        )
        .unwrap();
    let f_b = ext
        .extract(
            &tenant(),
            &r,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7))),
            Ipv6Grouping::default(),
        )
        .unwrap();
    let f_c = ext
        .extract(
            &tenant(),
            &r,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 42))),
            Ipv6Grouping::default(),
        )
        .unwrap();
    assert_eq!(f_a, f_b, "/24 partners must collide");
    assert_ne!(f_a, f_c, "different /24s must produce different hashes");
}

/// Pin: IPv6 truncation to the grouping's prefix, a /64 by default.
#[test]
fn ipv6_truncates_to_the_grouping_prefix() {
    let ext = extractor();
    let r = parts(Some("Mozilla/5.0"), None);
    let same_64 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xabcd, 0x0001, 0, 0, 0, 0x42));
    let same_64_too = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0xdb8, 0xabcd, 0x0001, 0xffff, 0xffff, 0xffff, 0x07,
    ));
    let same_48 = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0xdb8, 0xabcd, 0x9999, 0xffff, 0xffff, 0xffff, 0x07,
    ));
    let other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xfeed, 0x0001, 0, 0, 0, 0x42));
    let print = |address, grouping| ext.extract(&tenant(), &r, Some(address), grouping).unwrap();
    let default = Ipv6Grouping::default();
    assert_eq!(
        print(same_64, default),
        print(same_64_too, default),
        "/64 partners collide"
    );
    assert_ne!(
        print(same_64, default),
        print(same_48, default),
        "another /64 differs"
    );
    let grouped = Ipv6Grouping::new(48).unwrap();
    assert_eq!(
        print(same_64, grouped),
        print(same_48, grouped),
        "/48 partners collide under /48"
    );
    assert_ne!(
        print(same_64, grouped),
        print(other, grouped),
        "another /48 differs"
    );
}

/// Pin: Accept-Language parsing extracts the top entry only,
/// strips the q-value, and lowercases. `en-CH;q=0.9,en;q=0.5` →
/// `"en-ch"`.
#[test]
fn accept_language_takes_top_priority_only() {
    let ext = extractor();
    let r1 = parts(Some("Mozilla/5.0"), Some("en-CH;q=0.9,en;q=0.5"));
    let r2 = parts(Some("Mozilla/5.0"), Some("en-ch"));
    let f1 = ext
        .extract(&tenant(), &r1, None, Ipv6Grouping::default())
        .unwrap();
    let f2 = ext
        .extract(&tenant(), &r2, None, Ipv6Grouping::default())
        .unwrap();
    assert_eq!(
        f1, f2,
        "top entry of Accept-Language with q-value must equal the bare top entry"
    );
}

/// Pins that the `Accept-Language` value feeds the hash. An
/// `accept_language_top` that answered a constant (`None`, `Some("")`,
/// any fixed string) would give every request the same AL
/// contribution, so requests with *different* AL headers would hash
/// identically. So (a) a present AL changes the hash against an absent
/// one, and (b) two distinct AL values produce two distinct hashes.
#[test]
fn accept_language_value_actually_feeds_the_hash() {
    let ext = extractor();
    let no_al = parts(Some("Mozilla/5.0"), None);
    let with_en = parts(Some("Mozilla/5.0"), Some("en-CH"));
    let with_de = parts(Some("Mozilla/5.0"), Some("de-CH"));

    let h_none = ext
        .extract(&tenant(), &no_al, None, Ipv6Grouping::default())
        .unwrap();
    let h_en = ext
        .extract(&tenant(), &with_en, None, Ipv6Grouping::default())
        .unwrap();
    let h_de = ext
        .extract(&tenant(), &with_de, None, Ipv6Grouping::default())
        .unwrap();

    assert_ne!(
        h_none, h_en,
        "no Accept-Language vs en-CH must hash differently; \
             a constant-`None` mutant on accept_language_top would collapse them"
    );
    assert_ne!(
        h_en, h_de,
        "two distinct Accept-Language values must hash differently; \
             a constant-`Some(\"xyzzy\")` mutant would collapse them"
    );
}

/// An IPv4-mapped IPv6 address fingerprints like the IPv4 address it
/// carries: a dual-stack listener reports IPv4 clients this way, and
/// truncating the mapped form as IPv6 kept only zero bytes, so every IPv4
/// client shared one fingerprint input.
#[test]
fn ipv4_mapped_addresses_are_told_apart_and_match_plain_ipv4() {
    use std::net::{IpAddr, Ipv4Addr};

    let mapped =
        |a: u8, b: u8, c: u8, d: u8| IpAddr::V6(Ipv4Addr::new(a, b, c, d).to_ipv6_mapped());
    assert_eq!(
        truncate_ip(mapped(203, 0, 113, 7), Ipv6Grouping::default()),
        truncate_ip(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
            Ipv6Grouping::default()
        ),
        "the same /24 as plain IPv4"
    );
    assert_ne!(
        truncate_ip(mapped(203, 0, 113, 7), Ipv6Grouping::default()),
        truncate_ip(mapped(198, 51, 100, 7), Ipv6Grouping::default()),
        "different /24 ranges differ"
    );
}

/// Every IPv6 form that carries an IPv4 client (a translator, a NAT64
/// gateway, a 6to4 site, a Teredo server) fingerprints like that client's
/// /24 over IPv4, so the clients of one gateway are told apart; truncated as
/// plain IPv6 they kept only the gateway's own bytes and shared one input.
/// An address under the locally used NAT64 prefix keeps its /120.
#[test]
fn an_ipv6_form_that_carries_an_ipv4_client_fingerprints_as_that_client() {
    use axess_testing::ipv6_forms::embedding_v4;
    use std::net::IpAddr;

    let (one, two) = (
        Ipv4Addr::new(203, 0, 113, 7),
        Ipv4Addr::new(198, 51, 100, 9),
    );
    let neighbour = Ipv4Addr::new(203, 0, 113, 99);
    for (form_one, form_two) in embedding_v4(one).into_iter().zip(embedding_v4(two)) {
        let (a, b) = (IpAddr::V6(form_one.addr), IpAddr::V6(form_two.addr));
        assert_ne!(
            truncate_ip(a, Ipv6Grouping::default()),
            truncate_ip(b, Ipv6Grouping::default()),
            "{}: two clients share one fingerprint input",
            form_one.name
        );
        if form_one.name == "local-use nat64" {
            let mut expected = form_one.addr.octets();
            expected[15] = 0;
            assert_eq!(
                truncate_ip(a, Ipv6Grouping::default()),
                expected.to_vec(),
                "{}",
                form_one.name
            );
            continue;
        }
        assert_eq!(
            truncate_ip(a, Ipv6Grouping::default()),
            truncate_ip(IpAddr::V4(neighbour), Ipv6Grouping::default()),
            "{}: not the /24 of the client it carries",
            form_one.name
        );
    }
}

/// A plain IPv6 address, and one a bit outside a prefix that carries a
/// client, keeps its prefix under the grouping: a /64 by default.
#[test]
fn a_plain_ipv6_address_fingerprints_on_its_grouping_prefix() {
    for (address, bits, kept) in [
        ("2001:db8:1:2::1", 64, "2001:db8:1:2::"),
        ("2001:db8:1:2::1", 48, "2001:db8:1::"),
        ("2001:db8:1:2::1", 32, "2001:db8::"),
        ("64:ff9b:0:1::1", 64, "64:ff9b:0:1::"),
        ("2001:1::1", 64, "2001:1::"),
        ("2003::1", 56, "2003::"),
    ] {
        let kept: Ipv6Addr = kept.parse().expect("an IPv6 prefix");
        let grouping = Ipv6Grouping::new(bits).expect("a grouping");
        assert_eq!(
            truncate_ip(address.parse().expect("an IPv6 address"), grouping),
            kept.octets().to_vec(),
            "{address} /{bits}"
        );
    }
}

/// The headers of a request with `ua` as its `User-Agent` and the raw bytes
/// `al` as its `Accept-Language`, which need not be ASCII.
fn with_raw_language(ua: &str, al: &[u8]) -> HeaderMap {
    let mut headers = parts(Some(ua), None);
    headers.insert(
        header::ACCEPT_LANGUAGE,
        HeaderValue::from_bytes(al).expect("a header value"),
    );
    headers
}

/// The 32 bytes a 64-digit hex string spells.
fn known(hex: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex digits");
    }
    out
}

/// A top `Accept-Language` entry with bytes outside ASCII counts in the
/// fingerprint: it is cut at the first `,` or `;`, trimmed of ASCII white
/// space and lowered in its ASCII letters, as an ASCII entry is, so it
/// neither folds into "no header" nor depends on what follows it.
#[test]
fn a_non_ascii_accept_language_changes_the_fingerprint() {
    let ext = extractor();
    let none = ext
        .extract(
            &tenant(),
            &parts(Some("Mozilla/5.0"), None),
            None,
            Ipv6Grouping::default(),
        )
        .unwrap();
    let accented = ext
        .extract(
            &tenant(),
            &with_raw_language("Mozilla/5.0", b" X-\xc3\xa9T\xc3\xa9 ;q=0.8,en"),
            None,
            Ipv6Grouping::default(),
        )
        .unwrap();
    assert_ne!(
        accented, none,
        "a non-ASCII Accept-Language hashed as no header"
    );
    let lowered = ext
        .extract(
            &tenant(),
            &with_raw_language("Mozilla/5.0", b"x-\xc3\xa9t\xc3\xa9, de"),
            None,
            Ipv6Grouping::default(),
        )
        .unwrap();
    assert_eq!(
        accented, lowered,
        "the top entry is compared trimmed and lowered in its ASCII letters"
    );
    assert_eq!(
        accented.as_bytes(),
        &known("e5029bbc6637acb554fdd89f602303840f8e474a722602ac918be75a59430eac"),
        "the entry's own bytes are hashed"
    );
}

/// Fingerprints of ASCII headers keep the values they had: the domain
/// prefix, the field order and the bytes hashed are unchanged, so no stored
/// fingerprint of such a request is stranded.
#[test]
fn ascii_known_answers_are_unchanged() {
    let ext = extractor();
    let v4 = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)));
    for (headers, address, expected) in [
        (
            parts(Some("Mozilla/5.0"), Some("en-CH;q=0.9,en;q=0.5")),
            v4,
            "77ad3dc68c584f02a6e2bae57f01f37368116c847ea7b870972558d6ceb4582e",
        ),
        (
            parts(Some("Mozilla/5.0"), Some(" De-CH , fr")),
            None,
            "35f6a2040f034b0d9463af586eff94d7f6f6ef252f8616f51d3c1a60f7c4fdeb",
        ),
        (
            parts(Some("Mozilla/5.0"), None),
            None,
            "e2a1de2afa1e0d999a475881bf45807d6b42c79d0639f1e61b11e07bfd869844",
        ),
    ] {
        let hash = ext
            .extract(&tenant(), &headers, address, Ipv6Grouping::default())
            .unwrap();
        assert_eq!(hash.as_bytes(), &known(expected), "{headers:?}");
    }
}
