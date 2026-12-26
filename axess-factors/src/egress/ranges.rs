//! Which reserved range an address is in.

use super::ReservedRange;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The range of an IPv6 address, looking through the forms that carry IPv4.
pub(super) fn of_v6_embedding(ip: Ipv6Addr) -> Option<ReservedRange> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return of_v4(v4);
    }
    let seg = ip.segments();
    let o = ip.octets();
    let last = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    if seg[..6] == [0; 6] && !ip.is_loopback() && !ip.is_unspecified() {
        // `::a.b.c.d` is judged by the address in it; `::` and `::1` below.
        return of_v4(last).or_else(|| of_v6(ip));
    }
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        if seg[2..6] == [0; 4] {
            return of_v4(last);
        }
        if seg[2] == 1 {
            return of_v4(last).or(Some(ReservedRange::Private));
        }
    }
    if seg[0] == 0x2002 {
        // 6to4. The site behind it may hold an ISATAP host, judged as well.
        return of_v4(Ipv4Addr::new(o[2], o[3], o[4], o[5]))
            .or_else(|| isatap_host(seg, last).and_then(of_v4));
    }
    if seg[..4] == [0; 4] && seg[4] == 0xffff && seg[5] == 0 {
        // `::ffff:0:a.b.c.d`, the IPv4-translated form of a stateless
        // translator: the address in its last 32 bits, and a translator's
        // own spelling of it, never a public server's.
        return of_v4(last).or(Some(ReservedRange::Private));
    }
    if seg[0] == 0x2001 && seg[1] == 0 {
        // Teredo: the client's address, inverted, in the last 32 bits. The
        // tunnel ends at a host behind a NAT, never at a public server.
        let client = Ipv4Addr::new(!o[12], !o[13], !o[14], !o[15]);
        return of_v4(client).or(Some(ReservedRange::Private));
    }
    isatap_host(seg, last).and_then(of_v4).or_else(|| of_v6(ip))
}

/// The IPv4 host an ISATAP interface identifier tunnels to (RFC 5214), in
/// the last 32 bits, for an address that has one.
fn isatap_host(seg: [u16; 8], last: Ipv4Addr) -> Option<Ipv4Addr> {
    ((seg[4] & 0xfdff) == 0 && seg[5] == 0x5efe).then_some(last)
}

pub(super) fn of_v4(ip: Ipv4Addr) -> Option<ReservedRange> {
    let o = ip.octets();
    if ip.is_loopback() {
        Some(ReservedRange::Loopback)
    } else if ip == Ipv4Addr::new(169, 254, 169, 254) {
        Some(ReservedRange::Metadata)
    } else if ip.is_link_local() {
        Some(ReservedRange::LinkLocal)
    } else if ip.is_private() {
        Some(ReservedRange::Private)
    } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
        Some(ReservedRange::Shared)
    } else if o[0] == 0 {
        Some(ReservedRange::Unspecified)
    } else if ip.is_multicast() || ip.is_broadcast() {
        Some(ReservedRange::Multicast)
    } else if is_special_purpose_v4(o) {
        Some(ReservedRange::Private)
    } else {
        None
    }
}

/// The IANA special-purpose IPv4 ranges that are not globally reachable and
/// that no other range names: `192.0.0.0/24` (protocol assignments),
/// `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` (documentation),
/// `198.18.0.0/15` (benchmarking) and `240.0.0.0/4` (reserved); and
/// `192.88.99.0/24`, the relay range of 6to4 that RFC 7526 withdrew.
fn is_special_purpose_v4(o: [u8; 4]) -> bool {
    matches!(
        o,
        [192, 0, 0 | 2, _] | [192, 88, 99, _] | [198, 51, 100, _] | [203, 0, 113, _]
    ) || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240
}

fn of_v6(ip: Ipv6Addr) -> Option<ReservedRange> {
    let seg = ip.segments();
    if ip.is_loopback() {
        Some(ReservedRange::Loopback)
    } else if ip.is_unspecified() {
        Some(ReservedRange::Unspecified)
    } else if seg[0] == 0xfd00 && seg[1] == 0x0ec2 {
        Some(ReservedRange::Metadata)
    } else if (seg[0] & 0xffc0) == 0xfe80 {
        Some(ReservedRange::LinkLocal)
    } else if (seg[0] & 0xfe00) == 0xfc00 {
        Some(ReservedRange::UniqueLocal)
    } else if ip.is_multicast() {
        Some(ReservedRange::Multicast)
    } else if !is_global_unicast(seg) || is_special_purpose_v6(seg) {
        Some(ReservedRange::Private)
    } else {
        None
    }
}

/// Whether an address is in `2000::/3`, the only space IANA hands out for
/// global unicast addresses. What lies outside it is no public server's:
/// site-local `fec0::/10` (RFC 3879), of the special-purpose registry
/// `100::/64` (discard-only), `100:0:0:1::/64` (the dummy prefix of RFC
/// 9780) and `5f00::/16` (segment routing), and all the space nobody holds.
fn is_global_unicast(seg: [u16; 8]) -> bool {
    (seg[0] & 0xe000) == 0x2000
}

/// The ranges inside `2000::/3` that are no public server's, of the IANA
/// special-purpose registry: the protocol assignments `2001::/23` that have
/// no globally reachable entry of their own ([`is_public_assignment`]), and
/// `2001:db8::/32` and `3fff::/20` (documentation).
fn is_special_purpose_v6(seg: [u16; 8]) -> bool {
    (seg[0] == 0x2001 && seg[1] < 0x0200 && !is_public_assignment(seg))
        || matches!(seg, [0x2001, 0x0db8, ..])
        || (seg[0] == 0x3fff && seg[1] < 0x1000)
}

/// Whether an address of `2001::/23` is in a block the registry lists as
/// globally reachable: the anycast addresses `2001:1::1` to `2001:1::3`,
/// `2001:3::/32` (AMT), `2001:4:112::/48` (AS112), `2001:20::/28` (ORCHIDv2)
/// and `2001:30::/28` (drone identifiers).
fn is_public_assignment(seg: [u16; 8]) -> bool {
    matches!(
        seg,
        [_, 1, 0, 0, 0, 0, 0, 1..=3] | [_, 3 | 0x20..=0x3f, ..] | [_, 4, 0x0112, ..]
    )
}
