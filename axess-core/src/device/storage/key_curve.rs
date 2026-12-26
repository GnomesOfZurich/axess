//! Reading a device key that was stored without its curve, and naming it.
//!
//! Every device key was P-256 when 0.20 stored it, so its row holds the
//! coordinates `x` and `y` alone. A row written since names the curve as
//! `crv`. The re-seal of the device stores reads a row through this module
//! and writes the name into a key that lacks it.

use rmp_serde::decode::Error;
use serde_json::Value;

use crate::device::types::DeviceBinding;

/// The bindings `stored` holds as MessagePack, a device key that names no
/// curve read as the P-256 key it is, and whether there was one.
#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql"
))]
pub(crate) fn bindings_with_curves(stored: &[u8]) -> Result<(Vec<DeviceBinding>, bool), Error> {
    name_curves(rmp_serde::from_slice(stored)?)
}

/// The curve named in each device key of `bindings` that has none.
fn name_curves(mut bindings: Vec<Value>) -> Result<(Vec<DeviceBinding>, bool), Error> {
    let mut named = false;
    for binding in &mut bindings {
        let Some(Value::Object(key)) = binding.get_mut("public_key") else {
            continue;
        };
        if key.get("crv").is_none_or(Value::is_null) {
            key.insert("crv".to_owned(), Value::from("P-256"));
            named = true;
        }
    }
    let encoded =
        rmp_serde::to_vec_named(&bindings).map_err(<Error as serde::de::Error>::custom)?;
    Ok((rmp_serde::from_slice(&encoded)?, named))
}

#[cfg(feature = "valkey")]
pub(crate) use whole_row::device_with_curves;

#[cfg(feature = "valkey")]
mod whole_row {
    use super::{Error, Value, name_curves};
    use crate::authn::ids::{DeviceId, TenantId, UserId};
    use crate::device::types::{Device, DeviceTrustLevel, FingerprintHash};
    use axess_clock::Timestamp;

    /// A [`Device`] whose bindings are not read yet: the row of the Valkey
    /// store.
    #[derive(serde::Deserialize)]
    #[cfg_attr(test, derive(serde::Serialize))]
    pub(super) struct StoredDevice {
        id: DeviceId,
        tenant_id: TenantId,
        user_id: Option<UserId>,
        trust_level: DeviceTrustLevel,
        fingerprint_hash: FingerprintHash,
        first_seen_at: Timestamp,
        last_seen_at: Timestamp,
        revoked_at: Option<Timestamp>,
        #[serde(default)]
        demoted_at: Option<Timestamp>,
        #[serde(default)]
        pub(super) bindings: Vec<Value>,
    }

    /// The device `stored` holds as MessagePack, a device key that names no
    /// curve read as the P-256 key it is, and whether there was one.
    pub(crate) fn device_with_curves(stored: &[u8]) -> Result<(Device, bool), Error> {
        let row: StoredDevice = rmp_serde::from_slice(stored)?;
        let (bindings, named) = name_curves(row.bindings)?;
        let device = Device {
            id: row.id,
            tenant_id: row.tenant_id,
            user_id: row.user_id,
            trust_level: row.trust_level,
            fingerprint_hash: row.fingerprint_hash,
            first_seen_at: row.first_seen_at,
            last_seen_at: row.last_seen_at,
            revoked_at: row.revoked_at,
            demoted_at: row.demoted_at,
            bindings,
        };
        Ok((device, named))
    }
}

/// `bindings` as 0.20 stored them: the curve taken out of each device key.
#[cfg(test)]
pub(crate) fn bindings_stored_by_0_20(bindings: &[DeviceBinding]) -> Vec<u8> {
    let encoded = rmp_serde::to_vec_named(bindings).expect("MessagePack");
    let nameless = without_curves(rmp_serde::from_slice(&encoded).expect("bindings"));
    rmp_serde::to_vec_named(&nameless).expect("MessagePack")
}

/// `device` as 0.20 stored it: the curve taken out of its device key.
#[cfg(all(test, feature = "valkey"))]
pub(crate) fn device_stored_by_0_20(device: &crate::device::types::Device) -> Vec<u8> {
    let encoded = rmp_serde::to_vec_named(device).expect("MessagePack");
    let mut row: whole_row::StoredDevice = rmp_serde::from_slice(&encoded).expect("a row");
    row.bindings = without_curves(row.bindings);
    rmp_serde::to_vec_named(&row).expect("MessagePack")
}

#[cfg(test)]
fn without_curves(mut bindings: Vec<Value>) -> Vec<Value> {
    for binding in &mut bindings {
        if let Some(key) = binding.get_mut("public_key").and_then(Value::as_object_mut) {
            key.remove("crv").expect("the curve");
        }
    }
    bindings
}

#[cfg(test)]
mod tests;
