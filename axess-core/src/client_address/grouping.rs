//! [`Ipv6Grouping`]: how many leading bits of an IPv6 address name one
//! client, set once on the stack's edge.

use std::net::IpAddr;

use super::network::ClientNetwork;

/// How many leading bits of an IPv6 client address name one client: 32 to
/// 64, by default 64.
///
/// One IPv6 subscriber is routinely handed a whole /64, and many are handed
/// a /56 or a /48, so a client can rotate through every address below its
/// prefix. Every per-client key in axess reads a client address through
/// this one value: the request rate limiter's bucket, the login throttle's
/// key and the default device fingerprint. It is set once, on the stack's
/// edge ([`Edge::ipv6_grouping`](crate::stack::Edge::ipv6_grouping)), and
/// carried with the address the edge resolved
/// ([`ClientAddress::ipv6_grouping`](super::ClientAddress::ipv6_grouping)),
/// so the three never disagree about who one client is.
///
/// A shorter prefix names more addresses as one client: a site handed a
/// /48 cannot spread its guesses over 65,536 /64s, and every user of that
/// site shares its budget. An address that carries an IPv4 client
/// (IPv4-mapped, NAT64, 6to4, Teredo and the other translated forms) is
/// keyed as that IPv4 client whatever the grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv6Grouping {
    prefix: u8,
}

impl Ipv6Grouping {
    /// The shortest prefix a grouping may name.
    pub const MIN_PREFIX: u8 = 32;
    /// The longest prefix a grouping may name, and the default.
    pub const MAX_PREFIX: u8 = 64;

    /// A grouping of `prefix` bits, refused outside 32 to 64.
    ///
    /// Below 32 one key would name a whole regional allocation; past 64 one
    /// subscriber's /64 would be as many clients as it has addresses.
    pub const fn new(prefix: u8) -> Result<Self, Ipv6GroupingError> {
        match prefix {
            Self::MIN_PREFIX..=Self::MAX_PREFIX => Ok(Self { prefix }),
            _ => Err(Ipv6GroupingError { prefix }),
        }
    }

    /// The prefix length, in bits.
    pub const fn prefix(self) -> u8 {
        self.prefix
    }

    /// `address` as the rate limiter and the login throttle key it under
    /// this grouping: an IPv4 client as itself, an IPv6 address that
    /// carries an IPv4 client as that client, an address under the locally
    /// used NAT64 prefix (`64:ff9b:1::/48`) whole, and any other IPv6
    /// address as its prefix of [`prefix`](Self::prefix) bits, the bits
    /// below it cleared.
    ///
    /// The default device fingerprint keys a plain IPv6 address on the same
    /// prefix, but cuts an IPv4 client (carried or not) to its /24 and an
    /// address under the locally used NAT64 prefix to its /120.
    pub fn network(self, address: IpAddr) -> IpAddr {
        ClientNetwork::of(address, self).address()
    }
}

impl Default for Ipv6Grouping {
    /// A /64.
    fn default() -> Self {
        Self {
            prefix: Self::MAX_PREFIX,
        }
    }
}

/// A prefix outside 32 to 64 bits, refused by [`Ipv6Grouping::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an IPv6 grouping is a prefix of 32 to 64 bits, not {prefix}")]
pub struct Ipv6GroupingError {
    prefix: u8,
}

impl Ipv6GroupingError {
    /// The prefix that was refused.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }
}
