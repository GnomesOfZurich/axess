#![cfg(feature = "oidc")]
//! Addresses that are not public even though they do not look reserved: the
//! IPv6 forms that carry an IPv4 address, and the IPv4 special-purpose ranges.

use axess_factors::egress::{EgressPolicy, ReservedRange};
use std::net::{IpAddr, Ipv6Addr};

fn range(ip: &str) -> Option<ReservedRange> {
    ReservedRange::of(ip.parse::<IpAddr>().unwrap())
}

#[test]
fn ipv6_forms_embedding_reserved_ipv4_are_screened() {
    for (ip, want) in [
        ("64:ff9b::7f00:1", ReservedRange::Loopback),
        ("64:ff9b::a9fe:a9fe", ReservedRange::Metadata),
        ("64:ff9b::a00:1", ReservedRange::Private),
        ("64:ff9b:1::a00:1", ReservedRange::Private),
        ("2002:7f00:1::", ReservedRange::Loopback),
        ("2002:a9fe:a9fe::1", ReservedRange::Metadata),
        ("2002:c0a8:1::", ReservedRange::Private),
        ("::127.0.0.1", ReservedRange::Loopback),
        ("::10.0.0.1", ReservedRange::Private),
        ("::169.254.169.254", ReservedRange::Metadata),
    ] {
        assert_eq!(range(ip), Some(want), "{ip}");
    }
}

#[test]
fn ipv6_forms_embedding_a_public_ipv4_stay_reachable() {
    for ip in ["64:ff9b::808:808", "2002:808:808::", "2606:4700::1111"] {
        assert_eq!(range(ip), None, "{ip} is public");
    }
}

/// The NAT64 prefix is `64:ff9b`, both groups: an address that has only one
/// of the two is not a NAT64 address, so its last 32 bits do not make it
/// public, and outside `2000::/3` it is refused as every other such address.
#[test]
fn an_address_with_half_of_the_nat64_prefix_is_not_judged_as_nat64() {
    assert_eq!(range("2606:ff9b::7f00:1"), None);
    for ip in ["64:ff9a::7f00:1", "64:1::a9fe:a9fe", "64:ff9a::8.8.8.8"] {
        assert_eq!(range(ip), Some(ReservedRange::Private), "{ip}");
    }
}

/// `2000::/3` is the only space IANA hands out for global unicast
/// addresses: nothing outside it is a public server, whether a registry
/// entry names it or not. The one form that is, NAT64, stands for an IPv4
/// address, as an IPv4-mapped address does.
#[test]
fn no_address_outside_the_global_unicast_space_is_public() {
    for ip in [
        "4000::1",
        "1fff:ffff::1",
        "100:0:0:2::1",
        "200::1",
        "400::1",
        "8000::1",
        "e000::1",
        "f000::1",
        "fe00::1",
        "64:ff9b:2::808:808",
        "::1:0:0:1",
        "::8.8.8.8",
        "::ffff:0:8.8.8.8",
    ] {
        assert_eq!(range(ip), Some(ReservedRange::Private), "{ip}");
    }
    for ip in [
        "2000::1",
        "2a00::1",
        "3ffe::1",
        "64:ff9b::8.8.8.8",
        "::ffff:8.8.8.8",
    ] {
        assert_eq!(range(ip), None, "{ip}");
    }
}

/// The IPv6 ranges that are not a public server's, beside the unique-local
/// and link-local ones: the site-local prefix that came before unique-local
/// (RFC 3879), an ISATAP interface identifier (RFC 5214), which carries the
/// IPv4 address of a host inside a site, and the discard, benchmarking,
/// documentation and segment-routing prefixes of the IANA registry.
#[test]
fn the_ipv6_special_purpose_ranges_are_not_public() {
    for ip in [
        "fec0::1",
        "feff::1",
        "100::1",
        "2001:2::1",
        "2001:db8::1",
        "3fff::1",
        "5f00::1",
        "2606:4700::5efe:10.0.0.1",
        "2606:4700::200:5efe:192.168.0.1",
        // The rest of the protocol assignments, `2001::/23`.
        "2001:1::4",
        "2001:4::1",
        "2001:5::1",
        "2001:10::1",
        "2001:1ff:ffff::1",
        // ISATAP under the 6to4 prefix of a public address.
        "2002:808:808:0:200:5efe:10.0.0.1",
        "2002:808:808:0:0:5efe:169.254.169.254",
        "100:0:0:1::1",
    ] {
        assert!(range(ip).is_some(), "{ip} is not public");
    }
    for ip in [
        "2001:4860:4860::8888",
        "2606:4700::5efe:8.8.8.8",
        "2001:db7::1",
        // What the registry lists as globally reachable in `2001::/23`.
        "2001:1::1",
        "2001:1::3",
        "2001:3::1",
        "2001:4:112::1",
        "2001:20::1",
        "2001:3f:ffff::1",
        "2001:200::1",
        "2002:808:808::1",
        "2002:808:808:0:200:5efe:8.8.8.8",
    ] {
        assert_eq!(range(ip), None, "{ip} is public");
    }
}

#[test]
fn a_screened_policy_refuses_urls_naming_embedded_ipv4_hosts() {
    let policy = EgressPolicy::screened();
    for bad in [
        "https://[64:ff9b::a9fe:a9fe]/",
        "https://[2002:7f00:1::]/",
        "https://[::7f00:1]/",
        "https://[::10.0.0.1]/",
    ] {
        assert!(policy.check_url(bad, "issuer URL").is_err(), "{bad}");
    }
}

#[test]
fn the_ipv4_special_purpose_ranges_are_not_public() {
    for ip in [
        "192.0.0.8",
        "192.0.0.255",
        "198.18.0.1",
        "198.19.255.255",
        "240.0.0.1",
        "254.1.2.3",
        "192.0.2.1",
        "198.51.100.7",
        "203.0.113.200",
        "192.88.99.1",
    ] {
        assert!(range(ip).is_some(), "{ip} is special-purpose, not public");
    }
    for ip in [
        "192.0.1.1",
        "192.88.98.1",
        "192.88.100.1",
        "198.17.255.255",
        "198.20.0.1",
        "203.0.114.1",
    ] {
        assert_eq!(range(ip), None, "{ip} is public");
    }
    assert_eq!(range("255.255.255.255"), Some(ReservedRange::Multicast));
}

/// The table of forms and the screen agree: every form the table says
/// carries an IPv4 address is judged as that address.
#[test]
fn every_form_the_table_says_carries_an_ipv4_address_is_judged_as_that_address() {
    use axess_testing::ipv6_forms::IPV6_FORMS;
    for case in IPV6_FORMS.iter().filter(|c| c.carries_v4.is_some()) {
        let carried = case.carries_v4.expect("filtered");
        assert_eq!(
            range(case.address),
            range(carried),
            "{}: {} is not judged as {carried}",
            case.name,
            case.address
        );
        assert!(
            range(case.address).is_some(),
            "{}: the carried address is a documentation address, which is not public",
            case.name
        );
    }
}

/// Every embedding form of a reserved IPv4 address is refused under that
/// address's own name, for each reserved range the screen knows.
#[test]
fn every_embedding_form_of_a_reserved_ipv4_address_is_refused_by_its_name() {
    use axess_testing::ipv6_forms::embedding_v4;
    for (v4, want) in [
        ("127.0.0.1", ReservedRange::Loopback),
        ("10.0.0.1", ReservedRange::Private),
        ("169.254.169.254", ReservedRange::Metadata),
        ("169.254.0.9", ReservedRange::LinkLocal),
        ("100.64.0.1", ReservedRange::Shared),
    ] {
        for form in embedding_v4(v4.parse().unwrap()) {
            assert_eq!(
                ReservedRange::of(std::net::IpAddr::V6(form.addr)),
                Some(want),
                "{} of {v4}: {}",
                form.name,
                form.addr
            );
        }
    }
}

/// The IPv4-translated form and Teredo are the address they carry when that
/// one is reserved, and private otherwise: a translator's own spelling, and a
/// tunnel to a host behind a NAT, are never a public server.
#[test]
fn translated_and_teredo_forms_are_screened() {
    assert_eq!(
        range("::ffff:0:169.254.169.254"),
        Some(ReservedRange::Metadata)
    );
    assert_eq!(range("::ffff:0:10.0.0.1"), Some(ReservedRange::Private));
    assert_eq!(
        range("2001:0:c000:201:8000:63bf:5601:5601"),
        Some(ReservedRange::Metadata),
        "a Teredo client at the metadata address"
    );
    assert_eq!(
        range("2001:0:c000:201:8000:63bf:f7f7:f7f7"),
        Some(ReservedRange::Private),
        "a Teredo tunnel to a public client is still not a public server"
    );
    assert!(
        EgressPolicy::screened()
            .check_url("https://[::ffff:0:169.254.169.254]/", "issuer URL")
            .is_err()
    );
}

/// The blocks IANA's IPv6 Special-Purpose Address Registry lists as not
/// globally reachable, beside the ones the tests above name.
///
/// The right answers are the registry's, not the screen's: a row is added
/// when IANA adds one. Left out are the blocks it answers neither way (6to4
/// and Teredo, judged as the address they carry, and the retired
/// `2001:10::/28`) and the globally reachable assignments inside
/// `2001::/23`, such as `2001:20::/28`: refusing those too is the screen's to
/// decide.
const NOT_GLOBALLY_REACHABLE: [(&str, u32, &str); 12] = [
    ("64:ff9b:1::", 48, "local-use NAT64, RFC 8215"),
    ("100::", 64, "discard-only, RFC 6666"),
    ("100:0:0:1::", 64, "dummy prefix, RFC 9780"),
    ("2001:2::", 48, "benchmarking, RFC 5180"),
    ("2001:40::", 26, "unassigned in 2001::/23, RFC 2928"),
    ("2001:80::", 25, "unassigned in 2001::/23, RFC 2928"),
    ("2001:100::", 24, "unassigned in 2001::/23, RFC 2928"),
    ("2001:db8::", 32, "documentation, RFC 3849"),
    ("3fff::", 20, "documentation, RFC 9637"),
    ("5f00::", 16, "segment routing, RFC 9602"),
    ("fc00::", 7, "unique-local, RFC 4193"),
    ("fe80::", 10, "link-local, RFC 4291"),
];

#[test]
fn no_address_iana_lists_as_not_globally_reachable_is_public() {
    // In the last 32 bits, where a translated address stands: a public one.
    const PUBLIC_V4: u128 = 0x0808_0808;
    let mut public = Vec::new();
    for (block, bits, what) in NOT_GLOBALLY_REACHABLE {
        let first = u128::from(block.parse::<Ipv6Addr>().unwrap());
        let last = first | (u128::MAX >> bits);
        for ip in [first, first + 1, first | PUBLIC_V4, last].map(Ipv6Addr::from) {
            let url = format!("https://[{ip}]/");
            let fetched = EgressPolicy::screened().check_url(&url, "issuer URL");
            if ReservedRange::of(ip.into()).is_none() || fetched.is_ok() {
                public.push(format!("{ip} ({what})"));
            }
        }
    }
    assert!(public.is_empty(), "taken for public: {public:#?}");
}

/// The other side of the table: addresses of the public Internet stay
/// reachable, those next to a block above and those of the registries.
#[test]
fn public_addresses_beside_the_special_purpose_blocks_stay_reachable() {
    for ip in [
        "2001:200::1",
        "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
        "2001:db9::1",
        "2003::1",
        "2600::1",
        "2a00::1",
    ] {
        assert_eq!(range(ip), None, "{ip} is public");
        let url = format!("https://[{ip}]/");
        assert!(EgressPolicy::screened().check_url(&url, "u").is_ok());
    }
}
