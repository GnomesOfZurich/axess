//! A device key on P-384: an app or a browser registers it with an `ES384`
//! proof, the row keeps it with its curve, and the challenge it is handed is
//! answered by a later `ES384` proof under the stored key.

use super::*;

fn p384_key() -> SoftwareKey {
    SoftwareKey::p384_from_seed([9; 48])
}

async fn registers_and_proves(shape: KeyProofShape) {
    let (service, _) = service().await;
    let url = service.config().registration_url(ORIGIN);
    let jws = signed(&p384_key(), shape, &url, OFFER, true);
    let registered = service
        .register_device_key(
            &tenant(),
            &dev_id("laptop"),
            &user(),
            proof(&jws, shape, &url),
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
        shape,
        &refresh,
        &registered.challenge.to_text(),
        false,
    );
    service
        .prove_device_key(
            &tenant(),
            &dev_id("laptop"),
            proof(&jws, shape, &refresh),
            at(20),
        )
        .await
        .expect("an ES384 proof under the stored P-384 key");
}

#[tokio::test]
async fn an_app_key_on_p384_registers_and_proves_through_the_service() {
    registers_and_proves(KeyProofShape::App).await;
}

/// A browser that picks `ES384` from the offer has its P-384 key stored and
/// refreshes with it.
#[tokio::test]
async fn a_browser_key_on_p384_registers_and_proves_through_the_service() {
    registers_and_proves(KeyProofShape::Browser).await;
}

/// The current challenge signed by another key is recorded whatever curve
/// that key is on: signing `ES384` where the stored key is P-256 hides
/// nothing.
#[tokio::test]
async fn the_current_challenge_signed_on_another_curve_is_refused_and_recorded() {
    let (service, sink) = service().await;
    let challenge = register(&service, KeyProofShape::App)
        .await
        .unwrap()
        .challenge;
    let refused = async || {
        sink.count(
            AuthEventType::DeviceKeyProofRefused,
            AuthEventStatus::Suspicious,
        )
    };
    let url = service.config().refresh_url(ORIGIN);
    let send = async |challenge: &str, second: i64| {
        let jws = signed(&p384_key(), KeyProofShape::App, &url, challenge, false);
        service
            .prove_device_key(
                &tenant(),
                &dev_id("laptop"),
                proof(&jws, KeyProofShape::App, &url),
                at(second),
            )
            .await
    };

    // One for another challenge is stale, whoever signed it.
    let stale = send("an-old-challenge", 19).await;
    assert!(
        matches!(stale, Err(DeviceKeyError::Stale { .. })),
        "{stale:?}"
    );
    assert_eq!(refused().await, 0);

    let foreign = send(&challenge.to_text(), 20).await;
    assert_eq!(refused().await, 1, "{foreign:?}");
    assert!(
        matches!(
            foreign,
            Err(DeviceKeyError::Proof(KeyProofError::Signature))
        ),
        "{foreign:?}"
    );
}
