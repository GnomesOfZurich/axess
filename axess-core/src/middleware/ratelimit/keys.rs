//! Bucket-key derivation for the rate limiter.
//!
//! A limiter's key is fixed by the constructor that made it, and each key
//! kind is laid out here, bounded so that neither its length nor the number
//! of keys one identity can create is under the caller's control: an
//! over-long key is cut and suffixed with a digest of the whole, a header
//! value only selects one of [`HEADER_SLOTS`] sub-buckets of its user, and
//! an IPv6 client is keyed by its prefix under the edge's grouping, as the
//! IPv4 client it carries, or, under the locally used NAT64 prefix, by the
//! whole address (see [`ip_bucket`]). Every key starts with a kind (`ip:`,
//! `user:`, `login:` ...) so a value one caller chooses (a login name) can
//! never equal another kind's key, and a key that was cut can never equal
//! one that was not. A key is written into a fixed buffer ([`BucketKey`]),
//! and the strings of its group and its overflow bucket are made only when
//! a bucket is created, so writing the key of a request whose bucket exists
//! and finding that bucket allocate nothing. What a key is read from may
//! allocate before that: the login-identifier limiter normalises the
//! identifier it reads into a new string.

use super::bucket_key::BucketKey;
use crate::client_address::Ipv6Grouping;
use crate::client_address::network::{ClientNetwork, prefix_of};
use crate::validation::normalise_identifier;
use axess_identity::{TenantId, UserId};
use axum::http::HeaderValue;
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

/// Header sub-buckets one authenticated user can hold. A header value picks
/// its slot by digest, so a user sending any number of distinct values holds
/// at most this many buckets and cannot fill the shared table.
pub(super) const HEADER_SLOTS: u64 = 16;

/// Overflow buckets login identifiers fold into once the table is three
/// quarters full. The identifier's digest picks one, so the table grows by at
/// most this many buckets however many names are minted.
///
/// Every origin shares them, so an attacker who fills the table and then
/// drains them limits new identifiers for everyone: that is the cap's own
/// alarm, not something the fold hides.
pub(super) const LOGIN_OVERFLOW_BUCKETS: u64 = 1024;

/// The most live buckets one address group (an IPv4 /24, or an IPv6 prefix
/// 16 bits shorter than the grouping, a /48 under the default) may hold. A
/// new key past this folds into the group's shared overflow bucket, so one
/// allocation cannot fill the table with the prefixes it can mint.
pub(super) const GROUP_BUCKET_CAP: usize = 1024;

/// Longest bucket key (bytes). A key over this is cut and suffixed with a
/// digest of the whole key (see [`BucketKey`]), so a megabyte-sized
/// identifier cannot inflate per-bucket allocation and two long identifiers
/// that share a prefix still get different buckets. Real values (addresses,
/// UUIDs, identifiers) are far smaller than this.
pub(super) const MAX_KEY_LEN: usize = 256;

/// Bytes of the original key kept in front of the digest suffix.
pub(super) const KEPT_PREFIX_LEN: usize = MAX_KEY_LEN - 65;

/// Longest key left as it is. A cut key is at least `KEPT_PREFIX_LEN - 3`
/// (the cut backs up to a character boundary) plus the separator plus 64
/// digest characters long, so every cut key is longer than every key left
/// alone: a caller cannot submit the shortened form of someone else's long
/// key and land in that bucket.
pub(super) const MAX_NATURAL_KEY_LEN: usize = KEPT_PREFIX_LEN - 4;

/// `key` bounded to [`MAX_KEY_LEN`] bytes, as [`BucketKey`] bounds every
/// key: for a test that reads the bound on a whole string.
#[cfg(test)]
pub(super) fn bound_key(key: String) -> String {
    BucketKey::of(format_args!("{key}")).as_str().to_owned()
}

/// The sub-bucket slot a header value selects: the first eight bytes of its
/// SHA-256, modulo [`HEADER_SLOTS`].
fn header_slot(value: &str) -> u64 {
    let digest = Sha256::digest(value.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first) % HEADER_SLOTS
}

/// The name an address's bucket is keyed on: the network the login
/// throttle keys the same address on (see [`ClientNetwork`]), written as an
/// address and, for an IPv6 network, its prefix length.
///
/// An IPv4 client, and an IPv6 address that carries one (IPv4-mapped,
/// IPv4-translated, IPv4-compatible, NAT64, 6to4, Teredo), is keyed as that
/// IPv4 address, so the clients of one translator or relay are as many
/// buckets as they are clients. An address under the locally used NAT64
/// prefix is keyed whole (`/128`). Any other IPv6 address is keyed by its
/// prefix under the grouping, a /64 by default: a single IPv6 subscriber is
/// routinely handed a whole /64, so keying on the full address would give
/// one client 2^64 buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AddressBucket(ClientNetwork);

impl fmt::Display for AddressBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            ClientNetwork::V4(v4) => write!(f, "{v4}"),
            ClientNetwork::Whole(v6) => write!(f, "{v6}/128"),
            ClientNetwork::Prefix(net, bits) => write!(f, "{net}/{bits}"),
        }
    }
}

/// The bucket name of `addr` under `grouping`.
pub(super) fn ip_bucket(addr: IpAddr, grouping: Ipv6Grouping) -> AddressBucket {
    AddressBucket(ClientNetwork::of(addr, grouping))
}

/// The group an address counts against, a network and its prefix length:
/// the /24 of the IPv4 client it is keyed as, the /120 of an address keyed
/// whole (the place of an IPv4 /24 under the common /96 translator prefix),
/// or for any other IPv6 address the prefix 16 bits shorter than the one it
/// is keyed on, a /48 under the default grouping.
///
/// A /48 holds 65,536 /64s, each its own bucket, so one allocation could
/// otherwise mint enough keys to fill the table. Past [`GROUP_BUCKET_CAP`]
/// live buckets in a group, new keys of that group share the group's
/// overflow bucket. An IPv4 client behind a translator is grouped with its
/// IPv4 neighbours, not with every other client of the translator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct AddressGroup {
    network: IpAddr,
    bits: u8,
}

impl fmt::Display for AddressGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.bits)
    }
}

/// The group of `addr` under `grouping`.
pub(super) fn ip_group(addr: IpAddr, grouping: Ipv6Grouping) -> AddressGroup {
    match ClientNetwork::of(addr, grouping) {
        ClientNetwork::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            AddressGroup {
                network: IpAddr::V4(Ipv4Addr::new(a, b, c, 0)),
                bits: 24,
            }
        }
        ClientNetwork::Whole(v6) => AddressGroup {
            network: IpAddr::V6(prefix_of(v6, 120)),
            bits: 120,
        },
        ClientNetwork::Prefix(net, bits) => {
            let bits = bits.saturating_sub(16);
            AddressGroup {
                network: IpAddr::V6(prefix_of(net, bits)),
                bits,
            }
        }
    }
}

/// The shared bucket a new key folds into when it is refused its own,
/// named only when it is drawn on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Overflow {
    /// The overflow bucket of an address group.
    Group(AddressGroup),
    /// One of [`LOGIN_OVERFLOW_BUCKETS`], by its number.
    Login(u64),
}

impl Overflow {
    /// The overflow bucket's key.
    pub(super) fn key(self) -> BucketKey {
        match self {
            Self::Group(group) => BucketKey::of(format_args!("{group}:ovf")),
            Self::Login(slot) => BucketKey::of(format_args!("login-ovf:{slot}")),
        }
    }
}

/// Where a request's tokens come from, and what to do when that bucket does
/// not exist yet and the table cannot take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Target {
    /// The bucket key.
    pub(super) key: BucketKey,
    /// The address group this key counts against, when it is derived from an
    /// address. A new key is refused its own bucket once the group holds
    /// [`GROUP_BUCKET_CAP`].
    pub(super) group: Option<AddressGroup>,
    /// The shared bucket a new key folds into when it is refused its own.
    pub(super) fold_into: Option<Overflow>,
    /// Fold a new key into `fold_into` as soon as the table is three quarters
    /// full, not only when its group is. Set for login identifiers, which an
    /// unauthenticated caller mints freely.
    pub(super) fold_near_cap: bool,
    /// Whether other callers draw on this bucket too. The remaining count of
    /// such a bucket says something about other people, so it is not sent
    /// back in a header.
    pub(super) shared: bool,
}

impl Target {
    /// A plain bucket: no group, nothing to fold into.
    pub(super) fn plain(key: BucketKey) -> Self {
        Self {
            key,
            group: None,
            fold_into: None,
            fold_near_cap: false,
            shared: false,
        }
    }

    /// The bucket of a client address under `grouping`, of the kind `kind`,
    /// counted against its address group.
    pub(super) fn address(addr: IpAddr, grouping: Ipv6Grouping, kind: &str) -> Self {
        let group = ip_group(addr, grouping);
        Self {
            key: BucketKey::of(format_args!("{kind}{}", ip_bucket(addr, grouping))),
            fold_into: Some(Overflow::Group(group)),
            group: Some(group),
            // Each group has its own budget, so a prefix wider than a group
            // (an IPv6 /40 holds 256 of them) could still fill the table;
            // near the cap a new address joins its group's overflow bucket
            // instead of taking a slot.
            fold_near_cap: true,
            shared: false,
        }
    }
}

/// The bucket of a signed-in user.
pub(super) fn user_target(user: &UserId) -> Target {
    Target::plain(BucketKey::of(format_args!("user:{user}")))
}

/// The bucket of a tenant, which every user of the tenant draws on.
pub(super) fn tenant_target(tenant: &TenantId) -> Target {
    Target {
        shared: true,
        ..Target::plain(BucketKey::of(format_args!("tenant:{tenant}")))
    }
}

/// The bucket of a signed-in user and the slot a header's value selects. A
/// header value is the caller's own claim, so it only subdivides a bucket
/// the caller cannot choose: the user's. The identity and the `h:` prefix
/// keep one user's header values out of another user's buckets and out of
/// the address buckets. No header, or one that is not text, is a fixed
/// slot of the user's own, not a second budget in the address bucket.
pub(super) fn header_target(user: &UserId, value: Option<&HeaderValue>) -> Target {
    match value.and_then(|v| v.to_str().ok()) {
        Some(value) => Target::plain(BucketKey::of(format_args!(
            "h:{user}:{}",
            header_slot(value)
        ))),
        None => Target::plain(BucketKey::of(format_args!("h:{user}:none"))),
    }
}

/// The bucket of an internal caller: the name its secret was configured
/// under. The names are the configured set, so these buckets are too.
#[cfg(feature = "service-secret")]
pub(super) fn service_caller_target(name: &str) -> Target {
    Target::plain(BucketKey::of(format_args!("svc:{name}")))
}

/// The bucket of a bearer token's workload: its issuer and its subject,
/// each length-prefixed, so no pair spells another and one subject of two
/// issuers is two buckets.
#[cfg(feature = "bearer")]
pub(super) fn bearer_target(issuer: &str, subject: &str) -> Target {
    Target::plain(BucketKey::of(format_args!(
        "bearer:{}:{issuer}:{}:{subject}",
        issuer.len(),
        subject.len()
    )))
}

/// The bucket of a resolved workload: its tenant, length-prefixed, and its
/// id, the two fields that tell one workload principal from another.
pub(super) fn workload_target(tenant: &TenantId, workload: &str) -> Target {
    Target::plain(BucketKey::of(format_args!(
        "wl:{}:{tenant}:{workload}",
        written_len(tenant)
    )))
}

/// The length in bytes of `value` as written, counted without writing it
/// anywhere, for a length prefix that allocates nothing.
fn written_len(value: &impl fmt::Display) -> usize {
    struct Count(usize);
    impl fmt::Write for Count {
        fn write_str(&mut self, piece: &str) -> fmt::Result {
            self.0 += piece.len();
            Ok(())
        }
    }
    let mut count = Count(0);
    // The count takes every piece; only the value's own formatting can
    // fail, and `BucketKey::of` logs that when it writes the value.
    let _ = fmt::write(&mut count, format_args!("{value}"));
    count.0
}

/// The bucket of a custom key's answer, under a kind of its own.
pub(super) fn custom_target(key: &str) -> Target {
    Target::plain(BucketKey::of(format_args!("key:{key}")))
}

/// A login's identifier, normalised and folded, and the tenant it is scoped
/// to: the key of the per-account login limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoginKey {
    identifier: String,
    /// `Some(tenant)` for a tenant-scoped key.
    tenant: Option<TenantId>,
}

impl LoginKey {
    /// The key of `identifier` alone: normalised (trimmed, NFKC, lower case,
    /// invisible format characters dropped), or `None` when nothing is left.
    #[cfg(test)]
    pub(crate) fn new(identifier: impl AsRef<str>) -> Option<Self> {
        Some(Self {
            identifier: normalise_identifier(identifier.as_ref())?,
            tenant: None,
        })
    }

    /// [`new`](Self::new), scoped to `tenant`: the same identifier in two
    /// tenants gets two buckets, so repeated logins naming one address
    /// against another tenant cannot exhaust the first tenant's budget. The
    /// tenant is length-prefixed in the key, so no tenant and identifier
    /// pair can spell another's.
    #[cfg(test)]
    pub(crate) fn new_in_tenant(tenant: &TenantId, identifier: impl AsRef<str>) -> Option<Self> {
        Some(Self {
            identifier: normalise_identifier(identifier.as_ref())?,
            tenant: Some(*tenant),
        })
    }

    /// The key of `raw`, normalised and then folded by `fold`, scoped to
    /// `tenant` when there is one; `None` when nothing is left of it.
    pub(super) fn folded(
        raw: &str,
        fold: fn(String) -> String,
        tenant: Option<TenantId>,
    ) -> Option<Self> {
        let identifier = fold(normalise_identifier(raw)?);
        if identifier.is_empty() {
            return None;
        }
        Some(Self { identifier, tenant })
    }

    /// The key this identifier occupies, as a string, for a test that reads
    /// it whole.
    #[cfg(test)]
    pub(crate) fn bucket_key(&self) -> String {
        self.name().to_string()
    }

    /// The key this identifier occupies, kind-tagged so an unscoped
    /// identifier can never equal a scoped one: `u:{identifier}` or
    /// `t:{len}:{tenant}:{identifier}`, written where it is used.
    fn name(&self) -> LoginName<'_> {
        LoginName(self)
    }

    /// The bucket of this key: folded by identifier, not by origin, near the
    /// cap, so a client that fills the table with minted names cannot
    /// decide which bucket the next name lands in, and every origin that
    /// names one account draws on the same budget, which everyone who
    /// targets it shares.
    pub(super) fn target(&self) -> Target {
        let key = BucketKey::of(format_args!("login:{}", self.name()));
        Target {
            fold_into: Some(Overflow::Login(login_overflow_slot(&key))),
            key,
            group: None,
            fold_near_cap: true,
            shared: true,
        }
    }
}

/// A [`LoginKey`]'s key as written: see [`LoginKey::name`].
struct LoginName<'a>(&'a LoginKey);

impl fmt::Display for LoginName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let LoginKey { identifier, tenant } = self.0;
        match tenant {
            None => write!(f, "u:{identifier}"),
            Some(tenant) => write!(f, "t:{}:{tenant}:{identifier}", written_len(tenant)),
        }
    }
}

/// The overflow bucket a login identifier folds into near the cap: one of
/// [`LOGIN_OVERFLOW_BUCKETS`], chosen by the digest of its bucket key.
fn login_overflow_slot(bucket_key: &str) -> u64 {
    let digest = Sha256::digest(bucket_key.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(first) % LOGIN_OVERFLOW_BUCKETS
}

/// A short stand-in for `key` that is safe to log: the first eight bytes of
/// its HMAC-SHA256 under `secret`, in hex.
///
/// The key can be a login identifier or a user id, which a debug log should
/// not carry. A plain hash of an email address or username can be reversed
/// with a dictionary, so the hash is keyed with a per-instance random
/// `secret` that never leaves the process: two log lines of one instance for
/// one bucket still match, and nothing else can be recovered from them.
pub(super) fn fingerprint(secret: &[u8], key: &str) -> String {
    use hmac::Mac as _;
    let mut mac = crate::hmac::new_signer(secret);
    mac.update(key.as_bytes());
    mac.finalize()
        .into_bytes()
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
