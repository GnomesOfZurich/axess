//! A device row's key in the forms the stores write: a row written before
//! P-384 keys reads as the P-256 key it held, and a key of either curve
//! reads back as itself.

use axess_core::device_key::DevicePublicKey;
use serde::Serialize;

/// The key of a row 0.20 wrote: `x` and `y` in hex, and no curve, since every
/// device key was P-256.
#[derive(Serialize)]
struct WrittenBy020 {
    x: String,
    y: String,
}

fn written_by_0_20() -> WrittenBy020 {
    WrittenBy020 {
        x: "01".repeat(32),
        y: "02".repeat(32),
    }
}

const P256: DevicePublicKey = DevicePublicKey::P256 {
    x: [1; 32],
    y: [2; 32],
};

#[test]
fn a_device_row_written_by_0_20_reads_as_a_p256_key() {
    let json = serde_json::to_value(written_by_0_20()).expect("JSON");
    assert_eq!(
        serde_json::from_value::<DevicePublicKey>(json).expect("reads"),
        P256
    );
    // The stores write MessagePack with field names.
    let bytes = rmp_serde::to_vec_named(&written_by_0_20()).expect("MessagePack");
    assert_eq!(
        rmp_serde::from_slice::<DevicePublicKey>(&bytes).expect("reads"),
        P256
    );
}

#[test]
fn a_key_of_either_curve_reads_back_as_itself_and_names_its_curve() {
    let p384 = DevicePublicKey::P384 {
        x: [3; 48],
        y: [4; 48],
    };
    for (key, crv) in [(P256, "P-256"), (p384, "P-384")] {
        let bytes = rmp_serde::to_vec_named(&key).expect("MessagePack");
        assert_eq!(
            rmp_serde::from_slice::<DevicePublicKey>(&bytes).expect("reads"),
            key
        );
        assert_eq!(serde_json::to_value(key).expect("JSON")["crv"], crv);
    }
}

#[test]
fn a_row_naming_another_curve_or_the_wrong_length_is_refused() {
    let other = serde_json::json!({ "crv": "P-521", "x": "01".repeat(66), "y": "02".repeat(66) });
    assert!(serde_json::from_value::<DevicePublicKey>(other).is_err());
    let short = serde_json::json!({ "crv": "P-384", "x": "01".repeat(32), "y": "02".repeat(32) });
    assert!(serde_json::from_value::<DevicePublicKey>(short).is_err());
}
