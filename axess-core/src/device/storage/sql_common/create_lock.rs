//! The lock a create of a device takes on the engines that serialise
//! creates by a lock: PostgreSQL's transaction-scoped advisory lock (and
//! CockroachDB's, from v26.3) and MySQL's named lock. Both are made from one
//! digest of the create key `(tenant, fingerprint, owner)`, which reveals
//! nothing of the key and fits every engine's lock.

use crate::device::types::Device;

/// The SHA-256 digest of `device`'s create key.
fn create_key_digest(device: &Device) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"axess.device-create.v1\0");
    digest.update(device.tenant_id.to_string().as_bytes());
    digest.update([0]);
    digest.update(device.fingerprint_hash.as_bytes());
    digest.update([0]);
    if let Some(user) = device.user_id.as_ref() {
        digest.update(user.to_string().as_bytes());
    }
    digest.finalize().into()
}

/// The name of the lock a create of `device` takes on MySQL (`GET_LOCK`,
/// whose names hold at most 64 characters): a prefix and the digest of the
/// create key in base64.
#[cfg(feature = "mysql")]
pub(crate) fn create_lock_name(device: &Device) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    format!(
        "axess-device-create:{}",
        BASE64.encode(create_key_digest(device))
    )
}

/// The key of the transaction-scoped advisory lock a create of `device`
/// takes on PostgreSQL and CockroachDB (`pg_advisory_xact_lock(bigint)`):
/// the first eight bytes of the digest of the create key, big-endian.
///
/// It is computed here, not by the server, because CockroachDB has none of
/// PostgreSQL's text hash functions (`hashtext`). Two create keys whose
/// digests start alike serialise two unrelated creates, which costs time and
/// never correctness. A change to how it is made is a break for a rolling
/// upgrade: nodes on the two forms take different locks for one key.
#[cfg(feature = "postgres")]
pub(crate) fn create_lock_key(device: &Device) -> i64 {
    let digest = create_key_digest(device);
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(first)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authn::ids::testing;
    use crate::device::store::consistency::{at, device};
    use crate::device::types::{DeviceTrustLevel, FingerprintHash};

    fn sample() -> Device {
        device("lock", 7, DeviceTrustLevel::Seen, at(10))
    }

    /// The two engines lock on one definition of the key: the PostgreSQL key
    /// is the start of the digest the MySQL name carries.
    #[cfg(all(feature = "postgres", feature = "mysql"))]
    #[test]
    fn the_lock_key_is_the_start_of_the_digest_the_lock_name_carries() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
        let d = sample();
        let name = create_lock_name(&d);
        let digest = BASE64
            .decode(name.strip_prefix("axess-device-create:").unwrap())
            .unwrap();
        assert_eq!(digest.len(), 32);
        assert!(name.len() <= 64, "{name} is longer than GET_LOCK takes");
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        assert_eq!(create_lock_key(&d), i64::from_be_bytes(first));
    }

    /// Each part of the create key changes the digest, and the device's own
    /// id does not.
    #[test]
    fn the_digest_separates_tenant_fingerprint_and_owner() {
        let base = sample();
        let mut other_tenant = base.clone();
        other_tenant.tenant_id = testing::tenant("another-tenant");
        let mut other_fingerprint = base.clone();
        other_fingerprint.fingerprint_hash = FingerprintHash::from_bytes([8; 32]);
        let mut unowned = base.clone();
        unowned.user_id = None;
        let digests = [&base, &other_tenant, &other_fingerprint, &unowned].map(create_key_digest);
        for (i, a) in digests.iter().enumerate() {
            for b in &digests[i + 1..] {
                assert_ne!(a, b);
            }
        }
        let mut same_key = base.clone();
        same_key.id = testing::device("another-device");
        assert_eq!(create_key_digest(&same_key), create_key_digest(&base));
    }

    /// The key of a fixed device, computed apart from this code (SHA-256 of
    /// the same bytes in Python's hashlib): a change to the derivation is a
    /// rolling-upgrade break and has to be made on purpose.
    #[cfg(feature = "postgres")]
    #[test]
    fn the_lock_key_is_pinned() {
        assert_eq!(create_lock_key(&sample()), -1_467_604_325_000_721_193);
        let mut unowned = sample();
        unowned.user_id = None;
        assert_eq!(create_lock_key(&unowned), 3_913_329_235_013_094_975);
    }

    /// The MySQL name of the same device is the one 0.20.0 took, so a
    /// rolling upgrade of MySQL nodes keeps one lock for one key.
    #[cfg(feature = "mysql")]
    #[test]
    fn the_lock_name_is_pinned() {
        assert_eq!(
            create_lock_name(&sample()),
            "axess-device-create:66IFpGGBTNemtLf4f1vOkXHH23ZbIjiAbK+dk9KyLDU="
        );
    }
}
