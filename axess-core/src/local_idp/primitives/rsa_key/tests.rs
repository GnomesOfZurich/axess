//! The RSA constructors of `LocalIdpSigningKey`.

use super::*;

/// An imported RSA key under 2048 bits is refused.
#[test]
fn imported_rsa_key_below_2048_bits_is_refused() {
    let mut adapter = SecureRngAdapter(&axess_rng::SystemRng);
    let weak = RsaPrivateKey::new(&mut adapter, 1024).expect("1024-bit keygen");
    let der = weak.to_pkcs1_der().expect("encode");
    let err = LocalIdpSigningKey::from_rsa_pkcs1_der(der.as_bytes(), "weak", Algorithm::RS256)
        .expect_err("a 1024-bit key must be refused");
    assert!(
        matches!(
            err,
            LocalIdpKeyError::WeakKey {
                bits: 1024,
                min: 2048
            }
        ),
        "{err:?}"
    );
}

/// An unsupported algorithm is an error from every RSA constructor that
/// returns a `Result`, and from the `try_` generators; none panics.
#[test]
fn unsupported_algorithm_is_an_error_not_a_panic() {
    let err = LocalIdpSigningKey::from_rsa_pem("x", "k", Algorithm::ES256)
        .expect_err("RSA constructor with ES256");
    assert!(
        matches!(err, LocalIdpKeyError::UnsupportedAlgorithm(_)),
        "{err:?}"
    );
    let err = LocalIdpSigningKey::try_generate_rsa_with_algorithm(Algorithm::HS256)
        .expect_err("HS256 is not an RSA algorithm");
    assert!(
        matches!(err, LocalIdpKeyError::UnsupportedAlgorithm(_)),
        "{err:?}"
    );
    let err = LocalIdpSigningKey::try_generate_rsa_with_algorithm_and_rng(
        Algorithm::ES256,
        &axess_rng::SystemRng,
    )
    .expect_err("ES256 is not an RSA algorithm");
    assert!(
        matches!(err, LocalIdpKeyError::UnsupportedAlgorithm(_)),
        "{err:?}"
    );
}

/// The algorithm a PKCS#8 key is marked with when its holder restricted it
/// to RSASSA-PSS (RFC 4055, sections 1.2 and 3.1).
const ID_RSASSA_PSS: rsa::pkcs8::ObjectIdentifier =
    rsa::pkcs8::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");

/// A generated key in a PKCS#8 document marked RSASSA-PSS with no
/// parameters, the form `openssl genpkey -algorithm RSA-PSS` writes.
fn pkcs8_marked_pss() -> rsa::pkcs8::SecretDocument {
    use rsa::pkcs8::der::asn1::OctetStringRef;
    use rsa::pkcs8::{AlgorithmIdentifierRef, PrivateKeyInfoRef};
    let mut adapter = SecureRngAdapter(&axess_rng::SystemRng);
    let key = RsaPrivateKey::new(&mut adapter, RSA_KEY_BITS).expect("keygen");
    let pkcs1 = key.to_pkcs1_der().expect("encode");
    let algorithm = AlgorithmIdentifierRef {
        oid: ID_RSASSA_PSS,
        parameters: None,
    };
    PrivateKeyInfoRef::new(
        algorithm,
        OctetStringRef::new(pkcs1.as_bytes()).expect("an octet string"),
    )
    .try_into()
    .expect("PKCS#8 encode")
}

/// A PKCS#8 key marked RSASSA-PSS may sign only RSASSA-PSS, and the local
/// IdP signs RSASSA-PKCS1-v1_5 (`RS256`, `RS384`, `RS512`): neither the DER
/// nor the PEM constructor takes it.
#[test]
fn pkcs8_key_restricted_to_pss_is_refused() {
    let doc = pkcs8_marked_pss();
    let err = LocalIdpSigningKey::from_rsa_pkcs8_der(doc.as_bytes(), "k", Algorithm::RS256)
        .expect_err("a PKCS#8 DER key restricted to PSS must be refused");
    assert!(matches!(err, LocalIdpKeyError::DerParse(_)), "{err:?}");
    let pem = doc
        .to_pem("PRIVATE KEY", rsa::pkcs8::LineEnding::LF)
        .expect("PEM encode");
    let err = LocalIdpSigningKey::from_rsa_pem(&pem, "k", Algorithm::RS256)
        .expect_err("a PKCS#8 PEM key restricted to PSS must be refused");
    assert!(matches!(err, LocalIdpKeyError::PemParse(_)), "{err:?}");
}
