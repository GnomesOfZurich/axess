//! The client's address, resolved once per request from the peer address and
//! the forwarded headers of proxies you trust.
//!
//! [The stack's edge](crate::stack::Edge) runs [`TrustedProxies::resolve`]
//! before every other layer. A handler reads the answer as
//! [`ClientAddress`]; the audit context, the Cedar request context, the rate
//! limiter, the device fingerprint and the login throttle read the same
//! answer. A request with no peer address (a Unix socket) that its proxy did
//! not label is refused with 400 before the session or any handler runs.
//!
//! The edge also carries the [`Ipv6Grouping`]: how many leading bits of an
//! IPv6 address name one client. The rate limiter, the login throttle and the
//! default device fingerprint all key an IPv6 client on that prefix.
//!
//! # How the address is resolved
//!
//! A caller can write any `X-Forwarded-For` or `X-Real-IP` value, so a header
//! is never read on its own. The walk starts at the peer address of the
//! connection, which the caller cannot choose:
//!
//! - if the peer is not a trusted proxy, the peer is the client and the
//!   headers are ignored;
//! - otherwise the `X-Forwarded-For` chain is walked from the right, and the
//!   first address no trusted hop vouches for is the client. `X-Real-IP` is
//!   read only after
//!   [`proxy_overwrites_real_ip`](TrustedProxies::proxy_overwrites_real_ip),
//!   and only where there is no `X-Forwarded-For`.
//!
//! Name your proxies with [`TrustedProxies::from_cidrs`] wherever you can.
//! [`TrustedProxies::private_transport`] trusts any peer instead and returns
//! the rightmost entry. It is safe only while the listener cannot be reached
//! except through your own infrastructure; if it can, a direct caller's
//! headers are believed in full. The rate-limiting chapter of the book
//! compares the two.

use std::cell::Cell;
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};

use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;

use crate::stack::StackState;

pub use grouping::{Ipv6Grouping, Ipv6GroupingError};

/// A trusted reverse proxy: either one address or a CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrustedEntry {
    Exact(std::net::IpAddr),
    /// Network address plus prefix length, already masked at construction.
    Net(std::net::IpAddr, u8),
}

/// A CIDR string that could not be parsed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CidrParseError {
    /// No `/` separator, so no prefix length.
    #[error("missing '/' in CIDR: {0}")]
    MissingPrefix(String),
    /// The address before the `/` is not an IP address.
    #[error("invalid address in CIDR: {0}")]
    Address(String),
    /// The prefix length is not a number, or is wider than the family
    /// allows (over 32 for IPv4, over 128 for IPv6).
    #[error("invalid prefix length in CIDR: {0}")]
    Prefix(String),
    /// Bits are set below the prefix, so the spec names a host rather
    /// than a network: `10.0.0.5/8` is not `10.0.0.5`, it is the whole
    /// of `10.0.0.0/8`.
    ///
    /// Rejected rather than normalised: this list decides whose forwarded
    /// headers are believed, and normalising would silently widen one host
    /// to sixteen million addresses. Write the network (`10.0.0.0/8`) or
    /// the host (`10.0.0.5/32`).
    #[error("CIDR names a host, not a network (host bits set below the prefix): {0}")]
    HostBitsSet(String),
}

fn parse_cidr(spec: &str) -> Result<(std::net::IpAddr, u8), CidrParseError> {
    let (addr, prefix) = spec
        .split_once('/')
        .ok_or_else(|| CidrParseError::MissingPrefix(spec.to_string()))?;
    let addr: std::net::IpAddr = addr
        .trim()
        .parse()
        .map_err(|_| CidrParseError::Address(spec.to_string()))?;
    let prefix: u8 = prefix
        .trim()
        .parse()
        .map_err(|_| CidrParseError::Prefix(spec.to_string()))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(CidrParseError::Prefix(spec.to_string()));
    }
    // An operator who writes `10.0.0.5/8` meaning one host would
    // otherwise trust the entire /8 with no error and no warning.
    if !host_bits_clear(addr, prefix) {
        return Err(CidrParseError::HostBitsSet(spec.to_string()));
    }
    // A block written in IPv4-mapped form (`::ffff:10.0.0.0/104`) names
    // IPv4 proxies. Addresses are compared in their IPv4 form (see
    // `trusts_hop`), so the entry is kept in that form too, or it would
    // match neither an IPv4 peer nor the mapped peer a dual-stack listener
    // reports. A mapped network address has the `ffff` word set, so its
    // prefix covers at least the 96 bits before the IPv4 part.
    if let std::net::IpAddr::V6(v6) = addr
        && let Some(v4) = v6.to_ipv4_mapped()
    {
        let prefix = prefix
            .checked_sub(96)
            .ok_or_else(|| CidrParseError::Prefix(spec.to_string()))?;
        return Ok((std::net::IpAddr::V4(v4), prefix));
    }
    Ok((addr, prefix))
}

/// Whether `addr` has no bits set below `prefix`, i.e. it names a
/// network rather than a host inside one.
fn host_bits_clear(addr: std::net::IpAddr, prefix: u8) -> bool {
    match addr {
        // Shifting by the full width is undefined, so a prefix that
        // covers every bit (and so has no host bits) is handled first.
        std::net::IpAddr::V4(a) => prefix == 32 || u32::from(a) & (u32::MAX >> prefix) == 0,
        std::net::IpAddr::V6(a) => prefix == 128 || u128::from(a) & (u128::MAX >> prefix) == 0,
    }
}

/// Whether `addr` falls inside `net/prefix`. Mixed families never match:
/// an IPv4-mapped IPv6 peer is a different address, and silently treating
/// it as its IPv4 form would let a v6 client claim a v4 allowance. Both
/// sides arrive in canonical form: the address through `trusts_hop`, the
/// network through `parse_cidr`.
fn in_network(addr: std::net::IpAddr, net: std::net::IpAddr, prefix: u8) -> bool {
    match (addr, net) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(n)) => {
            // Shifting a u32 by 32 is undefined, so prefix 0 (match
            // everything) is handled before the shift.
            prefix == 0 || {
                let shift = 32 - u32::from(prefix);
                u32::from(a) >> shift == u32::from(n) >> shift
            }
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(n)) => {
            prefix == 0 || {
                let shift = 128 - u32::from(prefix);
                u128::from(a) >> shift == u128::from(n) >> shift
            }
        }
        _ => false,
    }
}

/// Set of trusted reverse proxies, as individual addresses or CIDR blocks.
///
/// When the request peer is in this set the forwarded headers are consulted;
/// otherwise the peer address itself is used. Populate it with your load
/// balancer's egress addresses or ranges, or use [`loopback_only`](Self::loopback_only)
/// for a same-host sidecar such as Envoy or NGINX in the same pod.
///
/// An empty set trusts nothing, which is the right configuration for a
/// service with no proxy in front of it: [`TrustedProxies::resolve`] then
/// only ever answers the peer address.
///
/// The set is given to the edge ([`Edge::new`](crate::stack::Edge::new),
/// [`Edge::with_peer`](crate::stack::Edge::with_peer) or
/// [`Edge::unix`](crate::stack::Edge::unix)), which runs the walk once per
/// request before anything else does.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    entries: std::sync::Arc<[TrustedEntry]>,
    peer: PeerTrust,
    real_ip: bool,
}

/// Whether the connection's own peer counts as infrastructure.
///
/// The walk asks two questions and they are not the same one. First,
/// *may I read the forwarded headers at all*, which is about the peer.
/// Second, *how far left do I walk before I reach the client*, which is
/// about entries in the chain. A single address set answers both only
/// while you can enumerate your proxies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum PeerTrust {
    /// The peer must appear in the address set. The default, and the
    /// right answer whenever you can name your proxies.
    #[default]
    Enumerated,
    /// Every connection reaching this process came through infrastructure
    /// the operator controls, whatever its address. See
    /// [`TrustedProxies::private_transport`].
    AnyPeer,
}

impl TrustedProxies {
    /// Build from individual addresses.
    pub fn new(addrs: impl IntoIterator<Item = std::net::IpAddr>) -> Self {
        Self {
            entries: addrs.into_iter().map(TrustedEntry::Exact).collect(),
            peer: PeerTrust::Enumerated,
            real_ip: false,
        }
    }

    /// Build from CIDR strings such as `"10.0.0.0/8"` or `"2001:db8::/32"`.
    /// A block in IPv4-mapped form, such as `"::ffff:10.0.0.0/104"`, names
    /// the IPv4 proxies `10.0.0.0/8` does.
    ///
    /// Ranges matter in practice: a cloud load balancer's egress addresses
    /// change, and an operator who cannot express the range tends to skip
    /// the trusted-proxy check altogether and read the headers unguarded,
    /// which is the outcome this type exists to prevent.
    pub fn from_cidrs<I, S>(specs: I) -> Result<Self, CidrParseError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let entries = specs
            .into_iter()
            .map(|spec| parse_cidr(spec.as_ref()).map(|(net, p)| TrustedEntry::Net(net, p)))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            entries: entries.into(),
            peer: PeerTrust::Enumerated,
            real_ip: false,
        })
    }

    /// Add CIDR blocks to an existing set, so addresses and ranges compose.
    pub fn with_cidrs<I, S>(self, specs: I) -> Result<Self, CidrParseError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut entries: Vec<TrustedEntry> = self.entries.iter().copied().collect();
        for spec in specs {
            let (net, prefix) = parse_cidr(spec.as_ref())?;
            entries.push(TrustedEntry::Net(net, prefix));
        }
        Ok(Self {
            entries: entries.into(),
            // Preserved, so `private_transport().with_cidrs(..)` reads as
            // "trust whatever connects, and also skip these known hops".
            peer: self.peer,
            real_ip: self.real_ip,
        })
    }

    /// Trust loopback only: a same-host reverse proxy, such as an Envoy or
    /// NGINX sidecar in the same pod.
    pub fn loopback_only() -> Self {
        Self::new([
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ])
    }

    /// Trust whatever peer connects, because nothing can reach this
    /// process except through infrastructure you control.
    ///
    /// Prefer [`from_cidrs`](Self::from_cidrs). Managed front ends
    /// generally publish their ranges, and an address set checks something
    /// this cannot.
    ///
    /// This is for when the list is the weak link: a published range that
    /// rotates has to be re-synced, and a stale one fails quietly, with
    /// every request resolving to the proxy and one bucket serving
    /// everybody. Where the operator can assert instead that nothing
    /// reaches this process except through infrastructure they control,
    /// that assertion does not go stale, and it is the topology rather
    /// than the address that authenticates the hop in front.
    ///
    /// The chain set stays empty unless you add to it, so the walk trusts
    /// the peer, reads the headers, finds no entry it vouches for, and
    /// returns the rightmost: the address the platform's ingress appended,
    /// which is the client. Where you can name a further hop, compose:
    ///
    /// ```
    /// # use axess_core::client_address::TrustedProxies;
    /// // Unpinnable platform ingress, in front of it a CDN you can name.
    /// let trusted = TrustedProxies::private_transport().with_cidrs(["203.0.113.0/24"])?;
    /// # let mut headers = axum::http::HeaderMap::new();
    /// # headers.insert("x-forwarded-for", "192.0.2.5, 198.51.100.7, 203.0.113.9".parse()?);
    /// # let client = trusted.resolve(&headers, Some("10.0.0.3".parse()?));
    /// # assert_eq!(client.map(|(address, _)| address), Some("198.51.100.7".parse()?));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Precondition
    ///
    /// **Your listener must not be reachable from the internet.** If it is,
    /// this trusts a direct caller's forwarded headers completely, which is
    /// the forgery the rest of this module exists to prevent. Bind to a
    /// unix socket, a private interface, or a port only the platform's
    /// ingress can route to, and check that it holds.
    ///
    /// It is weaker than an address set, and checkable: "can anything else
    /// reach this port" has an answer you can look up. Prefer [`from_cidrs`](Self::from_cidrs)
    /// wherever the addresses are knowable.
    pub fn private_transport() -> Self {
        Self {
            entries: Vec::new().into(),
            peer: PeerTrust::AnyPeer,
            real_ip: false,
        }
    }

    /// Assert that the proxy in front **overwrites** `X-Real-IP`, and read
    /// it where there is no `X-Forwarded-For`.
    ///
    /// Off by default, and the default is the safe one. `X-Real-IP` is an
    /// ordinary request header: a proxy that overwrites it with the peer
    /// and a proxy that forwards whatever the caller sent produce
    /// byte-identical requests, so the value alone cannot be told apart
    /// from a forgery. Unlike `X-Forwarded-For` there is no chain to walk
    /// and nothing to check the value against.
    ///
    /// Most proxies do not set it at all unless told to. nginx needs
    /// `proxy_set_header X-Real-IP $remote_addr`; Caddy never sets it, so
    /// behind Caddy this header is whatever the caller wrote. Turning this
    /// on where the premise does not hold hands an attacker the audit
    /// address, the rate-limit bucket and the tenant IP policy in one
    /// header they can rotate per request.
    ///
    /// Check your proxy's configuration, and prefer configuring it to set
    /// `X-Forwarded-For`, which the walk can audit.
    pub fn proxy_overwrites_real_ip(mut self) -> Self {
        self.real_ip = true;
        self
    }

    /// Whether the connection's peer may have its forwarded headers read.
    ///
    /// Distinct from [`trusts_hop`](Self::trusts_hop): this gates whether
    /// the chain is consulted at all, that one decides how far along it to
    /// walk.
    pub fn trusts_peer(&self, peer: std::net::IpAddr) -> bool {
        match self.peer {
            PeerTrust::AnyPeer => true,
            PeerTrust::Enumerated => self.trusts_hop(peer),
        }
    }

    /// Whether `addr` is a proxy of yours appearing in the forwarded
    /// chain, so the walk should step past it and keep going left.
    pub fn trusts_hop(&self, addr: std::net::IpAddr) -> bool {
        // A dual-stack listener reports an IPv4 peer as `::ffff:a.b.c.d`,
        // which matches no IPv4 entry; compare the IPv4 form.
        let addr = addr.to_canonical();
        self.entries.iter().any(|entry| match *entry {
            TrustedEntry::Exact(address) => address.to_canonical() == addr,
            TrustedEntry::Net(net, prefix) => in_network(addr, net, prefix),
        })
    }

    /// The client's address for this request, and how it was arrived at,
    /// as far as this set is willing to believe it.
    ///
    /// `peer` is the address the server accepted the connection from, or
    /// `None` where the transport has none: a unix-domain socket has no IP
    /// peer, and nothing for an address set to match.
    ///
    /// An untrusted peer is the answer and nothing forwarded is read. A
    /// trusted peer means the chain is walked from the right, and the
    /// first address no hop of yours vouches for is the client; a chain
    /// that names nobody behind the peer leaves the peer as the answer. No
    /// peer under [`private_transport`](Self::private_transport) walks the
    /// chain anyway, because that premise never needed the peer's
    /// address, only the guarantee that the request arrived through the
    /// right place. No peer with an address set is `None`: there is
    /// nothing to check against, and a header believed on its own is the
    /// forgery this module exists to prevent. So with a peer the answer is
    /// always `Some`.
    ///
    /// # Why the rightmost entry
    ///
    /// `X-Forwarded-For` is append-only: each hop adds the address it saw.
    /// A client can therefore send its own value, and a proxy that appends
    /// puts the real address after it:
    ///
    /// ```text
    /// client sends:  X-Forwarded-For: 10.0.0.1
    /// proxy appends:                  10.0.0.1, 203.0.113.9
    ///                                 ^^^^^^^^  ^^^^^^^^^^^
    ///                                 attacker  real client
    /// ```
    ///
    /// Taking the leftmost entry returns whatever the attacker chose, even
    /// through a proxy doing its job. So the walk runs from the right,
    /// skipping hops that are themselves trusted, and returns the first
    /// address that is not. Everything to its left is client-supplied and
    /// is discarded.
    ///
    /// A malformed entry stops the walk: once one hop's contribution
    /// cannot be read, which hop wrote what is no longer knowable. If
    /// every entry is trusted, the request originated inside the
    /// perimeter.
    ///
    /// `X-Real-IP` is not read unless
    /// [`proxy_overwrites_real_ip`](Self::proxy_overwrites_real_ip) says
    /// so, and then only where there is no `X-Forwarded-For`. It is a
    /// single value with no chain to audit, so a proxy that forwards a
    /// client-supplied one is indistinguishable from a proxy that set it,
    /// and believing it by default would be the forgery this module exists
    /// to prevent. Without that assertion the peer is the answer.
    pub fn resolve(
        &self,
        headers: &axum::http::HeaderMap,
        peer: Option<IpAddr>,
    ) -> Option<(IpAddr, Source)> {
        self.resolve_or_why(headers, peer).ok()
    }

    /// The walk [`resolve`](Self::resolve) runs, keeping why it found no
    /// address, which the edge's refusal names.
    pub(crate) fn resolve_or_why(
        &self,
        headers: &axum::http::HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<(IpAddr, Source), NoAddress> {
        match peer.map(|peer| peer.to_canonical()) {
            Some(peer) if !self.trusts_peer(peer) => Ok((peer, Source::Peer)),
            Some(peer) => Ok(client_from_chain(headers, self)
                .map(|addr| (addr, Source::Forwarded))
                // The peer is a proxy of ours, but the chain named nobody
                // behind it, so the request began at the proxy itself.
                .unwrap_or((peer, Source::Peer))),
            None if self.peer != PeerTrust::AnyPeer => Err(NoAddress::NoPeer),
            None => client_from_chain(headers, self).map(|addr| (addr, Source::Forwarded)),
        }
    }

    /// Whether this set can answer for a connection that has no peer
    /// address: only [`private_transport`](Self::private_transport) can, as
    /// an address set never matches a peer that is not there.
    pub(crate) fn answers_without_a_peer(&self) -> bool {
        self.peer == PeerTrust::AnyPeer
    }
}

/// The address in one `X-Forwarded-For` entry. Proxies write the peer as a
/// bare address, `ip:port`, `[v6]:port` or `[v6]`; the port is dropped. An
/// entry that is none of these has no address: it is not guessed at.
fn forwarded_entry_address(entry: &str) -> Option<IpAddr> {
    let entry = entry.trim();
    if let Ok(addr) = entry.parse::<IpAddr>() {
        return Some(addr);
    }
    if let Ok(socket) = entry.parse::<SocketAddr>() {
        return Some(socket.ip());
    }
    entry
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inner| inner.parse::<std::net::Ipv6Addr>().ok())
        .map(IpAddr::V6)
}

/// A trusted peer sent a forwarded chain that cannot be read, so the chain
/// names no client. The entry is the client's and stays out of the line.
fn warn_unreadable_chain() {
    tracing::warn!(
        target: "axess::client_address",
        "a trusted proxy sent an X-Forwarded-For chain that cannot be read; the request is \
         attributed to the proxy, or refused where the connection has no peer address"
    );
}

/// The client according to the forwarded headers: the rightmost entry
/// that no trusted hop vouches for, or why there is none.
///
/// The caller has already decided the peer may be believed.
fn client_from_chain(
    headers: &axum::http::HeaderMap,
    trusted: &TrustedProxies,
) -> Result<IpAddr, NoAddress> {
    // Every `X-Forwarded-For` field line, from the last to the first, not
    // just one.
    //
    // RFC 9110 §5.3 makes repeated field lines equivalent to one
    // comma-joined list, but `HeaderMap::get` returns only the first.
    // A client that sends its own `X-Forwarded-For` to a proxy that adds
    // a *separate* line rather than appending to the existing one would
    // otherwise have the whole walk run over attacker-chosen entries,
    // with the real address sitting in a line never read: defeating
    // this function entirely.
    let mut lines = headers.get_all("X-Forwarded-For").iter().rev().peekable();
    if lines.peek().is_some() {
        // An entry is read only when the walk reaches it: what the client
        // wrote stands to the left of what the proxies appended, and its
        // bytes, text or not, decide nothing about the entries after it.
        for entry in lines.flat_map(|line| line.as_bytes().rsplit(|&byte| byte == b',')) {
            let address = std::str::from_utf8(entry)
                .ok()
                .and_then(forwarded_entry_address);
            match address.map(|addr| addr.to_canonical()) {
                Some(addr) if trusted.trusts_hop(addr) => continue,
                Some(addr) => return Ok(addr),
                None => {
                    warn_unreadable_chain();
                    return Err(NoAddress::UnreadableChain);
                }
            }
        }
        return Err(NoAddress::OnlyTrustedHops);
    }

    // `X-Real-IP` carries no chain, so nothing in it can be audited: it is
    // trustworthy only where the proxy *overwrites* any client-supplied
    // value (nginx's `proxy_set_header X-Real-IP $remote_addr`), which is
    // an assertion only the operator can make, so it is theirs to make
    // explicitly. Without it the header is not read at all, because a
    // trusted peer that sets neither header leaves this one entirely in
    // the caller's hands. More than one field line means something
    // appended rather than overwrote, so the first is whatever the client
    // sent: fall back to the peer rather than believe it.
    if !trusted.real_ip {
        return Err(NoAddress::NoForwardedFor);
    }
    let mut real_ip = headers.get_all("X-Real-IP").iter();
    match (real_ip.next(), real_ip.next()) {
        (Some(value), None) => value
            .to_str()
            .ok()
            .and_then(|value| value.trim().parse::<IpAddr>().ok())
            .map(|addr| addr.to_canonical())
            .ok_or(NoAddress::RealIpNotOne),
        (None, _) => Err(NoAddress::NeitherHeader),
        (Some(_), Some(_)) => Err(NoAddress::RealIpNotOne),
    }
}

/// Why no client address could be named for a request. The edge answers
/// such a request 400 with [`body`](Self::body); the text is fixed per
/// reason and never holds a header's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoAddress {
    /// No `X-Forwarded-For`, under a set that does not read `X-Real-IP`.
    NoForwardedFor,
    /// Neither header, under a set that reads `X-Real-IP`.
    NeitherHeader,
    /// An `X-Forwarded-For` line that is not text, or an entry that is not
    /// an address.
    UnreadableChain,
    /// Every entry of the chain is a hop the set trusts.
    OnlyTrustedHops,
    /// `X-Real-IP` sent twice, or not an address.
    RealIpNotOne,
    /// An address set and a connection with no peer address: nothing to
    /// check the headers against.
    NoPeer,
    /// The edge's own address source named none, over a peer with no
    /// address.
    SuppliedNone,
}

impl NoAddress {
    /// The 400's body: one fixed sentence per reason.
    pub(crate) fn body(self) -> &'static str {
        match self {
            Self::NoForwardedFor => "no client address: the proxy did not set X-Forwarded-For",
            Self::NeitherHeader => {
                "no client address: the proxy set neither X-Forwarded-For nor X-Real-IP"
            }
            Self::UnreadableChain => "no client address: X-Forwarded-For could not be read",
            Self::OnlyTrustedHops => {
                "no client address: every X-Forwarded-For entry is a trusted proxy"
            }
            Self::RealIpNotOne => "no client address: X-Real-IP must be exactly one address",
            Self::NoPeer => "no client address: the connection has no peer address",
            Self::SuppliedNone => "no client address: the edge's address source named none",
        }
    }

    /// The reason as a log field.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NoForwardedFor => "no_forwarded_for",
            Self::NeitherHeader => "neither_header",
            Self::UnreadableChain => "unreadable_chain",
            Self::OnlyTrustedHops => "only_trusted_hops",
            Self::RealIpNotOne => "real_ip_not_one",
            Self::NoPeer => "no_peer",
            Self::SuppliedNone => "supplied_none",
        }
    }
}

// ── The resolved address ─────────────────────────────────────────────────────

/// How the address of a request was arrived at.
///
/// The address alone does not say what it is worth. "203.0.113.5, the peer
/// we accepted" and "203.0.113.5, the rightmost entry no trusted hop
/// vouched for" are different claims, and an auditor asking how you know
/// is asking this. [`Peer`](Self::Peer) on a deployment that has a proxy
/// says the trusted set does not name it.
///
/// A served request always has an address, so there is no unknown here.
/// The source an audit row stores is
/// [`IpSource`](crate::authn::event::IpSource), which keeps one for the
/// rows that attribute no client; [`IpSource::from`] maps each of these to
/// its namesake.
///
/// [`IpSource::from`]: crate::authn::event::IpSource
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// The peer the server accepted. It was not a proxy this deployment
    /// trusts, so nothing forwarded was read, or it was one and the chain
    /// named nobody behind it.
    Peer,
    /// The forwarded chain, walked against a peer that is trusted, or
    /// against every connection of a listener that only the proxy reaches.
    Forwarded,
    /// The edge's own address source
    /// ([`Edge::supplied`](crate::stack::Edge::supplied)), authenticated by
    /// something axess cannot see.
    Supplied,
}

impl Source {
    /// The wire string, for a log field. The stored source,
    /// [`IpSource`](crate::authn::event::IpSource), writes the same three.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::Forwarded => "forwarded",
            Self::Supplied => "supplied",
        }
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The address the edge resolved for a request, in its extensions. Read by
/// axess alone: a handler reads [`ClientAddress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Resolved {
    pub(crate) ip: IpAddr,
    pub(crate) source: Source,
    /// The IPv6 grouping the edge was built with.
    pub(crate) grouping: Ipv6Grouping,
}

impl Resolved {
    /// What the edge resolved for the request whose extensions these are.
    pub(crate) fn of(extensions: &axum::http::Extensions) -> Option<Self> {
        extensions.get::<Self>().copied()
    }
}

/// The address a request came from, as the edge resolved it.
///
/// An extractor under any level of the stack: a handler or a gate takes
/// it as an argument, and every request a served router handles has one,
/// so [`ip`](Self::ip) is an address, never an `Option`. Nothing builds one
/// out of a header, and it is not a value of the request's extensions: it
/// cannot be read from them or put there (it is not `Sync`), so a read that
/// would find nothing does not compile. Hold it by value; its accessors
/// copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddress {
    ip: IpAddr,
    source: Source,
    grouping: Ipv6Grouping,
    not_sync: PhantomData<Cell<()>>,
}

impl ClientAddress {
    /// The address the edge resolved, as a reader of it hands it out.
    pub(crate) fn from_resolved(resolved: Resolved) -> Self {
        Self {
            ip: resolved.ip,
            source: resolved.source,
            grouping: resolved.grouping,
            not_sync: PhantomData,
        }
    }

    /// The address.
    pub fn ip(&self) -> IpAddr {
        self.ip
    }

    /// How it was arrived at. See [`Source`].
    pub fn source(&self) -> Source {
        self.source
    }

    /// The IPv6 grouping the edge was built with
    /// ([`Edge::ipv6_grouping`](crate::stack::Edge::ipv6_grouping)).
    pub fn ipv6_grouping(&self) -> Ipv6Grouping {
        self.grouping
    }

    /// The address as the rate limiter and the login throttle key it:
    /// [`Ipv6Grouping::network`] under the edge's grouping.
    ///
    /// The default device fingerprint keys a plain IPv6 address on this
    /// same prefix, but cuts further what this returns whole: an IPv4
    /// client, or the IPv4 client an IPv6 address carries, to its /24, and
    /// an address under the locally used NAT64 prefix to its /120.
    pub fn network(&self) -> IpAddr {
        self.grouping.network(self.ip)
    }
}

impl<S: StackState> FromRequestParts<S> for ClientAddress {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        match Resolved::of(&parts.extensions) {
            Some(resolved) => Ok(Self::from_resolved(resolved)),
            // Every served request carries the edge's answer. A request
            // without it was built by hand, or rebuilt by an adopter layer
            // that dropped the request's extensions.
            None => {
                tracing::error!(
                    target: "axess::client_address",
                    "a request reached a ClientAddress reader without the address the edge \
                     resolves; it was not served through the stack's edge, or a layer rebuilt \
                     it without its extensions; answering 500"
                );
                Err(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }
}

mod grouping;
pub(crate) mod network;

#[cfg(test)]
mod tests;
