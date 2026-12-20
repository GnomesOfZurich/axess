use super::*;
use serde_json::json;

/// A point of each curve: the public key of a fixed scalar.
fn point(curve: EcCurve) -> EcPublicKey {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    match curve {
        EcCurve::P256 => {
            let secret = p256::SecretKey::from_slice(&[0x11; 32]).expect("a scalar");
            let point = secret.public_key().to_sec1_point(false);
            EcPublicKey::from_coordinates(
                curve,
                point.x().expect("x").as_slice(),
                point.y().expect("y").as_slice(),
            )
            .expect("a point")
        }
        EcCurve::P384 => {
            let secret = p384::SecretKey::from_slice(&[0x11; 48]).expect("a scalar");
            let point = secret.public_key().to_sec1_point(false);
            EcPublicKey::from_coordinates(
                curve,
                point.x().expect("x").as_slice(),
                point.y().expect("y").as_slice(),
            )
            .expect("a point")
        }
    }
}

const CURVES: [EcCurve; 2] = [EcCurve::P256, EcCurve::P384];

/// The thumbprint is RFC 7638's for a key of either curve: SHA-256 of the
/// JSON with exactly `crv`, `kty`, `x`, `y` in that order and no whitespace,
/// written here without the code under test.
#[test]
fn the_thumbprint_is_the_rfc_7638_digest_for_a_key_of_either_curve() {
    for curve in CURVES {
        let key = point(curve);
        let canonical = format!(
            r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            curve.jwk_name(),
            URL_SAFE_NO_PAD.encode(key.x()),
            URL_SAFE_NO_PAD.encode(key.y())
        );
        let expected: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
        assert_eq!(key.thumbprint(), expected, "{curve:?}");
        assert_eq!(key.thumbprint_text(), URL_SAFE_NO_PAD.encode(expected));
    }
    assert_ne!(
        point(EcCurve::P256).thumbprint(),
        point(EcCurve::P384).thumbprint()
    );
}

#[test]
fn the_public_jwk_of_either_curve_reads_back_as_the_same_key() {
    for curve in CURVES {
        let key = point(curve);
        let jwk = key.to_jwk();
        assert_eq!(jwk["crv"], curve.jwk_name());
        assert_eq!(jwk.as_object().map(|m| m.len()), Some(4));
        assert_eq!(EcPublicKey::from_jwk(&jwk), Ok(key));
    }
}

#[test]
fn each_member_is_held_to_its_curves_rule() {
    let p256 = point(EcCurve::P256).to_jwk();
    let p384 = point(EcCurve::P384).to_jwk();
    let long = |n: usize| json!(URL_SAFE_NO_PAD.encode(vec![1u8; n]));
    let cases: [(&serde_json::Value, &str, serde_json::Value, &str, &str); 9] = [
        (&p256, "kty", json!("RSA"), "kty", "must be `EC`"),
        (
            &p256,
            "crv",
            json!("P-521"),
            "crv",
            "must be `P-256` or `P-384`",
        ),
        (&p256, "x", json!(7), "x", "must be a string"),
        (
            &p256,
            "x",
            json!("***"),
            "x",
            "must be base64url without padding",
        ),
        (&p256, "x", long(48), "x", "must be 32 bytes"),
        (&p256, "y", long(31), "y", "must be 32 bytes"),
        (&p384, "x", long(32), "x", "must be 48 bytes"),
        (&p384, "y", long(49), "y", "must be 48 bytes"),
        (&p384, "y", serde_json::Value::Null, "y", "must be a string"),
    ];
    for (base, member, value, named, why) in cases {
        let mut jwk = base.clone();
        jwk[member] = value;
        assert_eq!(
            EcPublicKey::from_jwk(&jwk),
            Err(JwkRefusal::Member { member: named, why }),
            "{member}"
        );
    }
}

/// A key's curve is read from its `crv`, never guessed from the length of
/// its coordinates: a P-384 pair under `crv` `P-256` is refused.
#[test]
fn a_pair_of_one_curve_under_the_others_name_is_refused() {
    let mut jwk = point(EcCurve::P384).to_jwk();
    jwk["crv"] = json!("P-256");
    assert!(matches!(
        EcPublicKey::from_jwk(&jwk),
        Err(JwkRefusal::Member { member: "x", .. })
    ));
}

/// A key read on one curve is refused by a `crv` naming the other before
/// its coordinates are read, and is read as usual when the `crv` matches.
#[test]
fn a_key_read_on_one_curve_is_refused_by_a_crv_naming_the_other() {
    for (curve, other) in [
        (EcCurve::P256, EcCurve::P384),
        (EcCurve::P384, EcCurve::P256),
    ] {
        let key = point(curve);
        assert_eq!(EcPublicKey::from_jwk_on(&key.to_jwk(), curve), Ok(key));
        let mut unread = key.to_jwk();
        unread["x"] = json!("***");
        assert_eq!(
            EcPublicKey::from_jwk_on(&unread, other),
            Err(JwkRefusal::OtherCurve {
                found: curve,
                expected: other
            })
        );
    }
}

#[test]
fn a_pair_that_is_no_point_of_its_curve_is_refused() {
    for curve in CURVES {
        let key = point(curve);
        let mut y = key.y().to_vec();
        y[0] ^= 1;
        assert_eq!(EcPublicKey::from_coordinates(curve, key.x(), &y), None);
        let mut jwk = key.to_jwk();
        jwk["y"] = json!(URL_SAFE_NO_PAD.encode(&y));
        assert_eq!(EcPublicKey::from_jwk(&jwk), Err(JwkRefusal::NotOnCurve));
    }
    let stored = EcPublicKey::P384 {
        x: [1; 48],
        y: [2; 48],
    };
    assert!(!stored.is_on_curve());
}

#[test]
fn every_private_member_is_refused_and_a_non_object_too() {
    for member in PRIVATE_JWK_MEMBERS {
        let mut jwk = point(EcCurve::P384).to_jwk();
        jwk[member] = json!("AA");
        assert_eq!(
            EcPublicKey::from_jwk(&jwk),
            Err(JwkRefusal::PrivateMaterial),
            "{member}"
        );
    }
    assert_eq!(
        refuse_private_members(&json!("a string")),
        Err(JwkRefusal::NotAnObject)
    );
}

#[test]
fn each_curve_names_its_algorithm_and_back() {
    for curve in CURVES {
        assert_eq!(EcCurve::from_jwk_name(curve.jwk_name()), Some(curve));
        assert_eq!(
            EcCurve::from_jws_algorithm(curve.jws_algorithm()),
            Some(curve)
        );
    }
    assert_eq!(EcCurve::from_jws_algorithm("ES512"), None);
    assert_eq!(EcCurve::from_jwk_name("P-521"), None);
}
