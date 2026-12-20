//! Key bounding: length and header sub-buckets, the client-address extractor
//! end to end, and the log fingerprint of a key. The address keys themselves
//! are tested in `carried_client`.

use super::*;
use keys::{HEADER_SLOTS, bound_key};

/// A key within the natural limit passes through unchanged. One between that
/// and `MAX_KEY_LEN` is cut, so no uncut key can equal a cut one.
#[test]
fn a_key_within_the_limit_is_unchanged() {
    let at_limit = "x".repeat(MAX_KEY_LEN - 70);
    assert_eq!(bound_key(at_limit.clone()), at_limit);
    let above = "x".repeat(MAX_KEY_LEN);
    assert_ne!(bound_key(above.clone()), above);
    let short = "y".repeat(100);
    assert_eq!(bound_key(short.clone()), short);
}

/// Two long identifiers that share their first 256 bytes get different
/// buckets: in one bucket, either could drain the other's.
#[test]
fn long_keys_sharing_a_prefix_get_different_buckets() {
    let prefix = "p".repeat(MAX_KEY_LEN);
    let a = bound_key(format!("{prefix}-victim-suffix"));
    let b = bound_key(format!("{prefix}-attacker-suffix"));
    assert_ne!(a, b);
    assert!(a.len() <= MAX_KEY_LEN && b.len() <= MAX_KEY_LEN);
    assert_eq!(a, bound_key(format!("{prefix}-victim-suffix")), "stable");
}

/// The cut lands inside a multi-byte character: the result is still valid
/// and still within the limit.
#[test]
fn a_cut_inside_a_multibyte_character_stays_valid_and_bounded() {
    let key = "a".repeat(MAX_KEY_LEN - 66) + &"🚀".repeat(20);
    let out = bound_key(key.clone());
    assert!(out.len() <= MAX_KEY_LEN, "len {}", out.len());
    assert_ne!(out, bound_key(format!("{key}x")));
}

fn user_key(user: &str, value: &str) -> String {
    keys::header_target(
        &user.parse().unwrap(),
        Some(&HeaderValue::from_str(value).unwrap()),
    )
    .key
    .to_string()
}

const USER: &str = "00000000-0000-4000-8000-00000000000a";
const OTHER: &str = "00000000-0000-4000-8000-00000000000b";

/// One user sending thousands of distinct header values holds at most
/// `HEADER_SLOTS` keys, so the shared table cannot be filled from one
/// identity.
#[test]
fn distinct_header_values_of_one_user_map_to_a_bounded_set_of_keys() {
    let keys: std::collections::HashSet<String> = (0..5_000)
        .map(|i| user_key(USER, &format!("value-{i}")))
        .collect();
    assert!(
        keys.len() as u64 <= HEADER_SLOTS,
        "{} keys for one user",
        keys.len()
    );
    assert!(keys.len() > 1, "values still spread over several slots");
}

/// A second user's slots are not the first user's.
#[test]
fn header_slots_are_per_user() {
    assert_ne!(user_key(USER, "v"), user_key(OTHER, "v"));
}

/// Spreading one user's header values cannot create more buckets in the
/// table than the slot count.
#[test]
fn a_header_flood_by_one_user_adds_at_most_the_slot_count_of_buckets() {
    let store = test_store(10, Duration::from_secs(60));
    for i in 0..5_000 {
        store.try_acquire_at(&user_key(USER, &format!("v{i}")), t_zero());
    }
    assert!(store.entries() as u64 <= HEADER_SLOTS);
}

/// Many addresses of one /64 share one bucket.
#[test]
fn the_client_address_key_buckets_a_slash_64_together() {
    let a = Target::address(
        "2001:db8::1".parse().unwrap(),
        Ipv6Grouping::default(),
        "ip:",
    );
    let b = Target::address(
        "2001:db8::2".parse().unwrap(),
        Ipv6Grouping::default(),
        "ip:",
    );
    assert_eq!(a.key, b.key);
}

/// The debug log carries a fingerprint, not the raw key.
#[test]
fn the_fingerprint_hides_the_key_and_is_stable() {
    let secret = [7u8; 32];
    let fp = keys::fingerprint(&secret, "alice@example.com");
    assert_eq!(fp.len(), 16);
    assert!(!fp.contains("alice"));
    assert_eq!(fp, keys::fingerprint(&secret, "alice@example.com"));
    assert_ne!(fp, keys::fingerprint(&secret, "bob@example.com"));
    assert_ne!(fp, keys::fingerprint(&[8u8; 32], "alice@example.com"));
}

/// Every key marker is a zero-sized type that is `Clone` and `Copy`, as the
/// markers of a type parameter are: what a key reads with (a header's name,
/// a custom key's function, the login limit's bound) is held by the limiter,
/// never by its marker.
#[test]
fn every_key_marker_is_zero_sized_and_copy() {
    use crate::middleware::ratelimit::limit_key;
    fn size<K: Copy + Eq + std::fmt::Debug + Send + Sync + 'static>() -> usize {
        std::mem::size_of::<K>()
    }
    let sizes = [
        size::<limit_key::ClientAddress>(),
        size::<limit_key::Peer>(),
        size::<limit_key::User>(),
        size::<limit_key::Tenant>(),
        size::<limit_key::LoginIdentifier>(),
        size::<limit_key::Header>(),
        size::<limit_key::Custom<crate::stack::Guarded>>(),
        size::<limit_key::WorkloadPrincipal>(),
    ];
    assert_eq!(sizes, [0; 8]);
}

/// The bound as a whole string reads it: kept up to the natural length, else
/// cut at a character boundary and suffixed with the digest of the whole.
fn bounded_whole(key: &str) -> String {
    use sha2::{Digest, Sha256};
    let natural = MAX_KEY_LEN - 69;
    if key.len() <= natural {
        return key.to_owned();
    }
    let mut cut = MAX_KEY_LEN - 65;
    while !key.is_char_boundary(cut) {
        cut -= 1;
    }
    let digest: String = Sha256::digest(key.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{}:{digest}", &key[..cut])
}

/// A key written in several pieces, at every length around the cut and with
/// characters of every width straddling it, is bounded exactly as the whole
/// string would be.
#[test]
fn a_key_written_in_pieces_is_bounded_as_the_whole_string() {
    for filler in ["a", "é", "€", "🚀"] {
        for count in 40..280 {
            let body = filler.repeat(count / filler.len() + 1);
            let body = &body[..body
                .char_indices()
                .map(|(i, _)| i)
                .take_while(|&i| i <= count)
                .last()
                .unwrap_or(0)];
            let whole = format!("ip:{body}:{count}");
            let pieces = super::super::bucket_key::BucketKey::of(format_args!("ip:{body}:{count}"));
            assert_eq!(pieces.as_str(), bounded_whole(&whole), "{filler} x {count}");
            assert!(pieces.len() <= MAX_KEY_LEN, "{filler} x {count}");
        }
    }
}
