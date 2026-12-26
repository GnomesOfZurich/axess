// Fuzz the two readers of address ranges: `IpPolicy`, a tenant's list of the
// addresses that may sign in, and `TrustedProxies::from_cidrs`, the list of
// the proxies whose forwarded headers are believed.
//
// Invariant, for an entry and an address drawn from the input: both agree
// with the entry's network computed on 128-bit numbers. A policy that allows
// the entry admits exactly the addresses inside it, and one that denies it
// exactly those outside, so the two are opposites for every entry that reads.
// An entry that does not read admits nobody from either list. The proxy
// reader takes an entry exactly when it names a network, no host bit set
// below its prefix, and then trusts exactly the addresses inside it, of its
// own family: a wide IPv6 block vouches for no IPv4 proxy. An IPv4 address
// and its IPv6-mapped form are always answered alike.
//
// The input is an address of 17 bytes (the family, then the address), and
// the entry's text after it. The address is asked about as it is, and moved
// into the entry's network, so the inside of a long prefix is reached.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axess_core::authn::IpPolicy;
use axess_core::client_address::TrustedProxies;
use libfuzzer_sys::fuzz_target;

/// An address as the 128-bit number of its IPv6 form, IPv4 mapped.
fn number(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

/// An entry's text as the number of its address and the bits of its prefix,
/// counted in the IPv6 form: written apart from both readers.
fn network(entry: &str) -> Option<(u128, u32)> {
    let mut parts = entry.splitn(2, '/');
    let address: IpAddr = parts.next()?.parse().ok()?;
    let width = if address.is_ipv4() { 32 } else { 128 };
    let prefix = match parts.next() {
        Some(digits) => digits.parse::<u32>().ok().filter(|&bits| bits <= width)?,
        None => width,
    };
    Some((number(address), prefix + 128 - width))
}

/// The bits a prefix leaves to the hosts of its network.
fn host_bits(prefix: u32) -> u128 {
    u128::MAX.checked_shr(prefix).unwrap_or(0)
}

/// The other form of an address: IPv4 mapped, or a mapped one as IPv4.
fn other_form(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(v4) => Some(IpAddr::V6(v4.to_ipv6_mapped())),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((address, entry)) = data.split_first_chunk::<17>() else {
        return;
    };
    let Ok(entry) = std::str::from_utf8(entry) else {
        return;
    };
    let [family, bytes @ ..] = *address;
    let asked = if family & 1 == 0 {
        IpAddr::V4(Ipv4Addr::from([bytes[0], bytes[1], bytes[2], bytes[3]]))
    } else {
        IpAddr::V6(Ipv6Addr::from(bytes))
    };

    let read = network(entry);
    let allow = IpPolicy {
        allow: vec![entry.into()],
        deny: Vec::new(),
    };
    let deny = IpPolicy {
        allow: Vec::new(),
        deny: vec![entry.into()],
    };
    // The proxy reader takes a space around either half and asks for a
    // prefix; everything else is the same entry.
    let proxies = TrustedProxies::from_cidrs([entry]);
    let spaced = entry
        .split_once('/')
        .map(|(address, prefix)| format!("{}/{}", address.trim(), prefix.trim()));
    let trusted = spaced
        .as_deref()
        .and_then(network)
        .filter(|&(base, prefix)| {
            // A mapped address with fewer than 96 bits has the `ffff` word below
            // its prefix, so it has a host bit set as well.
            base & host_bits(prefix) == 0
        });
    assert_eq!(proxies.is_ok(), trusted.is_some(), "{entry:?}: {proxies:?}");

    let mut addresses = vec![asked];
    if let Some((base, prefix)) = read.or(trusted) {
        let inside = (base & !host_bits(prefix)) | (number(asked) & host_bits(prefix));
        addresses.push(IpAddr::V6(Ipv6Addr::from(inside)));
    }
    let mapped: Vec<IpAddr> = addresses.iter().copied().filter_map(other_form).collect();
    addresses.extend(mapped);
    for ip in addresses {
        let within = |(base, prefix): (u128, u32)| (base ^ number(ip)) & !host_bits(prefix) == 0;
        let member = read.map(within);
        assert_eq!(
            allow.is_allowed(ip),
            member == Some(true),
            "{ip} by a policy that allows {entry:?}"
        );
        assert_eq!(
            deny.is_allowed(ip),
            member == Some(false),
            "{ip} by a policy that denies {entry:?}"
        );
        if let (Ok(proxies), Some(network)) = (&proxies, trusted) {
            let is_v4 = |number: u128| number >> 32 == 0xFFFF;
            assert_eq!(
                proxies.trusts_hop(ip),
                within(network) && is_v4(number(ip)) == is_v4(network.0),
                "{ip} as a hop of {entry:?}"
            );
        }
    }
});
