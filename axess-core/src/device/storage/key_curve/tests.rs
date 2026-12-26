//! A device key stored without its curve gets it, and nothing else in the
//! row changes.

use super::*;
use crate::device::store::consistency::at;
use crate::device::store::key_contract::key_binding;

fn bindings() -> Vec<DeviceBinding> {
    vec![
        DeviceBinding::Refresh {
            family_id: "fam-1".to_owned(),
            issued_at: at(0),
            last_used_at: at(0),
        },
        key_binding(7, 2),
    ]
}

#[test]
fn a_key_without_a_curve_is_named_p256_and_the_rest_is_kept() {
    let old = bindings_stored_by_0_20(&bindings());
    assert_eq!(
        bindings_with_curves(&old).expect("reads"),
        (bindings(), true)
    );

    let new = rmp_serde::to_vec_named(&bindings()).expect("MessagePack");
    assert_ne!(new, old, "the case: the old row lacks the curve");
    assert_eq!(
        bindings_with_curves(&new).expect("reads"),
        (bindings(), false)
    );
}

#[cfg(feature = "valkey")]
#[test]
fn a_whole_device_has_its_key_named() {
    use crate::device::store::consistency::device;
    use crate::device::types::DeviceTrustLevel;
    let mut device = device("keyed", 1, DeviceTrustLevel::Trusted, at(5));
    device.demoted_at = Some(at(6));
    device.revoked_at = Some(at(7));
    device.bindings = bindings();

    let old = device_stored_by_0_20(&device);
    assert_eq!(
        device_with_curves(&old).expect("reads"),
        (device.clone(), true)
    );
    let new = rmp_serde::to_vec_named(&device).expect("MessagePack");
    assert_eq!(device_with_curves(&new).expect("reads"), (device, false));
}

/// Coordinates that are no P-256 key's are not made one by the name.
#[test]
fn a_key_of_another_length_without_a_curve_is_an_error() {
    let mut row: Vec<Value> =
        rmp_serde::from_slice(&bindings_stored_by_0_20(&bindings())).expect("bindings");
    row[1]["public_key"]["x"] = Value::from("01".repeat(48));
    let stored = rmp_serde::to_vec_named(&row).expect("MessagePack");
    assert!(bindings_with_curves(&stored).is_err());
}

#[test]
fn bytes_that_are_no_row_are_an_error() {
    assert!(bindings_with_curves(b"\xc1").is_err());
}
