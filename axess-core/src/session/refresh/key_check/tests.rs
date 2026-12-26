//! A token that names a device, refreshed by a refresh given neither the
//! device store nor the device-key service.

use crate::authn::ids::DeviceId;
use crate::session::refresh::test_support::{
    fixture_tenant, fixture_user, now, store, test_config,
};
use crate::session::refresh::{
    IssueRequest, Refresh, RefreshError, RefreshToken, RefreshTokenConfig, RefreshTokenStore,
    issue_refresh_token,
};
use crate::testing::MemoryRefreshTokenStore;
use crate::testing::mock_random::MockRng;

/// A token issued at [`now`] that names `device`, or no device.
async fn issue(
    store: &MemoryRefreshTokenStore,
    config: &RefreshTokenConfig,
    rng: &MockRng,
    device: Option<DeviceId>,
) -> (String, RefreshToken) {
    issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: device,
            tenant_provider: None,
        },
        config,
        store,
        rng,
        now(),
    )
    .await
    .unwrap()
}

/// A refresh that was given neither the device store nor the key service
/// cannot tell whether the device a token names holds a key, so it does not
/// refresh that token into a session that may need to be bound: it refuses
/// by name, and the token is left as it was.
#[tokio::test]
async fn a_device_named_token_refreshed_with_no_device_or_key_check_is_refused() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(41);
    let device = axess_identity::testing::device("laptop");
    let (plaintext, record) = issue(&store, &config, &rng, Some(device)).await;

    let refused = Refresh::new(&plaintext, &fixture_tenant(), |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(
        matches!(refused, Err(RefreshError::KeyCheckMissing)),
        "{refused:?}"
    );
    let row = store.find_token(&record.token_hash).await.unwrap().unwrap();
    assert!(!row.revoked, "nothing was rotated or revoked");
}

/// A token that names no device has nothing to check, and refreshes with
/// neither the device store nor the key service.
#[tokio::test]
async fn a_token_that_names_no_device_refreshes_without_a_device_check() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(42);
    let (plaintext, _) = issue(&store, &config, &rng, None).await;

    let (session, rotated) = Refresh::new(&plaintext, &fixture_tenant(), |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await
        .expect("a token with no device refreshes");
    assert!(session.key_binding.is_none());
    assert!(rotated.is_some(), "rotation is on");
}

/// The named opt-out refreshes the same token without looking at its device
/// or its key: the session is bound to no key, and the session and the
/// replacement token carry the device on.
#[tokio::test]
async fn the_named_opt_out_refreshes_a_device_named_token_unbound() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(43);
    let device = axess_identity::testing::device("laptop");
    let (plaintext, _) = issue(&store, &config, &rng, Some(device)).await;

    let (session, rotated) = Refresh::new(&plaintext, &fixture_tenant(), |_| async { true })
        .without_device_or_key_check()
        .run(&store, &config, &rng, now())
        .await
        .expect("the opt-out refreshes the token");
    assert!(session.key_binding.is_none());
    assert_eq!(session.device_id, Some(device));
    assert_eq!(rotated.expect("rotation is on").1.device_id, Some(device));
}

/// A browser proof names no endpoint, so a proof made for the session
/// layer's refresh path would stand at any other place its challenge is
/// taken. Refresh-token rotation takes only the app's shape: a sound
/// browser-shaped proof over the device's current challenge, presented
/// with the device's token, is refused as a proof that is not the key's.
#[tokio::test]
async fn a_browser_shaped_proof_is_refused_at_rotation() {
    use crate::device::DeviceTrustLevel;
    use crate::device::store::{DeviceStore, MemoryDeviceStore, consistency};
    use crate::device_key::{DeviceKeyConfig, DeviceKeyService, KeyProof, KeyProofShape};
    use axess_factors::key_proof::ProofTarget;
    use axess_factors::key_proof::testing::SoftwareKey;

    const OFFER: &str = "v1.offer";
    let origin = "https://app.example";
    let devices = MemoryDeviceStore::new();
    let row = crate::device::types::Device {
        tenant_id: fixture_tenant(),
        user_id: Some(fixture_user()),
        ..consistency::device("laptop", 1, DeviceTrustLevel::Seen, now())
    };
    let device = row.id;
    devices.save(&row, now()).await.unwrap();
    let keys = DeviceKeyService::new(devices, DeviceKeyConfig::new(origin))
        .unwrap()
        .with_rng(MockRng::new(44));
    let signer = SoftwareKey::from_seed([7; 32]);
    let browser = axess_factors::key_proof::KeyProofShape::Browser;
    let registration_url = keys.config().registration_url(origin);
    let registration = signer.sign(
        browser,
        ProofTarget {
            method: "POST",
            url: &registration_url,
        },
        OFFER,
        true,
    );
    let challenge = keys
        .register_device_key(
            &fixture_tenant(),
            &device,
            &fixture_user(),
            KeyProof {
                jws: &registration,
                shape: KeyProofShape::Browser,
                method: "POST",
                url: &registration_url,
            },
            OFFER,
            now(),
        )
        .await
        .expect("the browser registers its key")
        .challenge;

    let store = store();
    let config = test_config();
    let rng = MockRng::new(45);
    let (plaintext, _) = issue(&store, &config, &rng, Some(device)).await;
    let refresh_url = keys.config().refresh_url(origin);
    let replayed = signer.sign(
        browser,
        ProofTarget {
            method: "POST",
            url: &refresh_url,
        },
        &challenge.to_text(),
        false,
    );
    let refused = Refresh::new(&plaintext, &fixture_tenant(), |_| async { true })
        .device_key(
            &keys,
            Some(KeyProof {
                jws: &replayed,
                shape: KeyProofShape::Browser,
                method: "POST",
                url: &refresh_url,
            }),
        )
        .device_store(keys.store())
        .run(&store, &config, &rng, now())
        .await;
    assert!(
        matches!(refused, Err(RefreshError::KeyProofInvalid)),
        "{refused:?}"
    );
}
