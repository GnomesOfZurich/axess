//! The rules of a stored device row that every backend applies alike: its
//! create key, its order in an answer, the precision of its times, what a save
//! may write over, and when a demotion is stamped.

use crate::device::types::{Device, DeviceTrustLevel};
use axess_clock::Timestamp;

/// `true` when `other` is a live row of the key
/// [`DeviceStore::create_or_find`](super::DeviceStore::create_or_find)
/// creates under: `device`'s tenant, fingerprint and exact owner, and not
/// revoked.
pub(crate) fn shares_create_key(other: &Device, device: &Device) -> bool {
    other.trust_level != DeviceTrustLevel::Revoked
        && other.tenant_id == device.tenant_id
        && other.fingerprint_hash == device.fingerprint_hash
        && other.user_id == device.user_id
}

/// Newest-sighted first, ties broken by the smaller device id, so every
/// backend returns the same device for equal `last_seen_at` whatever its
/// iteration order. Sightings are compared as whole seconds, the precision
/// every backend stores (see [`whole_second`]), so two instants within one
/// second tie on every backend alike.
pub(crate) fn order_newest_first(a: &Device, b: &Device) -> std::cmp::Ordering {
    b.last_seen_at
        .unix_seconds()
        .cmp(&a.last_seen_at.unix_seconds())
        .then_with(|| a.id.cmp(&b.id))
}

/// `dt` floored to the second: the precision every backend stores and
/// compares timestamps at. The SQL stores keep Unix seconds, so the memory
/// and Valkey stores floor on write too, and a decision taken on a row (the
/// newest sighting, whether a sighting moves the clock, a sweep window) comes
/// out the same whatever the backend.
pub(crate) fn whole_second(dt: Timestamp) -> Timestamp {
    Timestamp::from_unix_seconds(dt.unix_seconds()).unwrap_or(dt)
}

/// The row a [`DeviceStore::save`](super::DeviceStore::save) stores for
/// `device`: a revoked row with no `revoked_at` gets `now`, so it has a grace
/// clock and can be purged, and every timestamp is a [`whole_second`].
pub(crate) fn for_save(device: &Device, now: Timestamp) -> Device {
    let mut row = device.clone();
    if row.trust_level == DeviceTrustLevel::Revoked && row.revoked_at.is_none() {
        row.revoked_at = Some(now);
    }
    row.first_seen_at = whole_second(row.first_seen_at);
    row.last_seen_at = whole_second(row.last_seen_at);
    row.revoked_at = row.revoked_at.map(whole_second);
    row.demoted_at = row.demoted_at.map(whole_second);
    row
}

/// `true` when a save must leave a stored row at `stored` alone: a save never
/// un-revokes, and it never rewrites a revoked row either, so a stale copy of
/// a revoked device (an older `revoked_at`, older bindings) cannot restart its
/// purge grace clock or bring old state back.
pub(crate) fn blocks_save(stored: DeviceTrustLevel) -> bool {
    stored == DeviceTrustLevel::Revoked
}

/// The `demoted_at` a row carries after its trust level moves from `from`
/// to `to` at `now`, given the value it carried before.
///
/// Moving `Trusted` to `Seen` stamps `now`; staying `Seen` (or moving to
/// `Seen` from a level that was never trusted) keeps what the row had; every
/// other target clears it, so a promotion to `Trusted` starts a fresh ladder.
/// Every backend applies exactly this rule.
pub(crate) fn demotion_stamp(
    from: DeviceTrustLevel,
    to: DeviceTrustLevel,
    current: Option<Timestamp>,
    now: Timestamp,
) -> Option<Timestamp> {
    match (from, to) {
        (DeviceTrustLevel::Trusted, DeviceTrustLevel::Seen) => Some(now),
        (_, DeviceTrustLevel::Seen) => current,
        _ => None,
    }
}
