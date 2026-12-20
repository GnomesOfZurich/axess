//! A device key on P-384: an app registers it with an `ES384` proof, the row
//! keeps it with its curve, and the challenge it is handed is answered by a
//! later `ES384` proof under the stored key.

use super::*;

fn p384_key() -> SoftwareKey {
    SoftwareKey::p384_from_seed([9; 48])
}

#[tokio::test]
async fn an_app_key_on_p384_registers_and_proves_through_the_service() {
    let (service, _) = service().await;
    let url = service.config().registration_url(ORIGIN);
    let jws = signed(&p384_key(), KeyProofShape::App, &url, OFFER, true);
    let registered = service
        .register_device_key(
            &tenant(),
            &dev_id("laptop"),
            &user(),
            proof(&jws, KeyProofShape::App, &url),
            OFFER,
            at(10),
        )
        .await
        .expect("an ES384 registration over P-384");
    let row = service
        .store()
        .load_fresh(&tenant(), &dev_id("laptop"))
        .await
        .unwrap()
        .unwrap();
    let stored = key_of(&row.bindings).expect("the key is on the row");
    assert!(matches!(stored.public_key, DevicePublicKey::P384 { .. }));
    assert_eq!(
        *stored.public_key,
        DevicePublicKey::from(p384_key().public())
    );

    let refresh = service.config().refresh_url(ORIGIN);
    let jws = signed(
        &p384_key(),
        KeyProofShape::App,
        &refresh,
        &registered.challenge.to_text(),
        false,
    );
    service
        .prove_device_key(
            &tenant(),
            &dev_id("laptop"),
            proof(&jws, KeyProofShape::App, &refresh),
            at(20),
        )
        .await
        .expect("an ES384 proof under the stored P-384 key");
}

/// A browser registers with the `ES256` the server offers: a browser-shaped
/// registration signed `ES384` over P-384 is refused and stores nothing.
#[tokio::test]
async fn a_browser_registration_over_p384_is_refused() {
    let (service, _) = service().await;
    let url = service.config().registration_url(ORIGIN);
    let jws = signed(&p384_key(), KeyProofShape::Browser, &url, OFFER, true);
    let refused = service
        .register_device_key(
            &tenant(),
            &dev_id("laptop"),
            &user(),
            proof(&jws, KeyProofShape::Browser, &url),
            OFFER,
            at(10),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(DeviceKeyError::Proof(KeyProofError::Algorithm))
        ),
        "{refused:?}"
    );
}
