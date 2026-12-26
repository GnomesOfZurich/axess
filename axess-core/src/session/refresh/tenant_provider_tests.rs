//! `RefreshToken::tenant_provider`: set at issue, copied by every rotation,
//! and `None` for a token stored before the field.

use super::test_support::{fixture_tenant, fixture_user, now, store, test_config};
use super::*;
use crate::testing::MemoryRefreshTokenStore;
use crate::testing::mock_random::MockRng;

async fn issued(
    store: &MemoryRefreshTokenStore,
    config: &RefreshTokenConfig,
    rng: &MockRng,
    tenant_provider: Option<&str>,
) -> (String, RefreshToken) {
    issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: tenant_provider.map(str::to_owned),
        },
        config,
        store,
        rng,
        now(),
    )
    .await
    .expect("issued")
}

async fn refreshed(
    plaintext: &str,
    store: &MemoryRefreshTokenStore,
    config: &RefreshTokenConfig,
    rng: &MockRng,
) -> (SessionData, Option<(String, RefreshToken)>) {
    Refresh::new(plaintext, &fixture_tenant(), |_| async { true })
        .without_device_check()
        .run(store, config, rng, now())
        .await
        .expect("refreshes")
}

/// The provider is set at issue and every member of the family has it.
#[tokio::test]
async fn the_provider_survives_every_rotation_of_the_family() {
    let (store, config, rng) = (store(), test_config(), MockRng::new(51));
    let (mut plaintext, first) = issued(&store, &config, &rng, Some("sso")).await;
    assert_eq!(first.tenant_provider.as_deref(), Some("sso"));

    for _ in 0..3 {
        let (_, rotated) = refreshed(&plaintext, &store, &config, &rng).await;
        let (next, child) = rotated.expect("rotated");
        assert_eq!(child.tenant_provider.as_deref(), Some("sso"));
        assert_eq!(child.tenant_id, first.tenant_id);
        assert_eq!(child.family_id, first.family_id);
        let stored = store.find_token(&child.token_hash).await.unwrap().unwrap();
        assert_eq!(stored.tenant_provider.as_deref(), Some("sso"));
        plaintext = next;
    }
}

/// Without rotation, the row that a change of pepper stores again keeps it.
#[tokio::test]
async fn the_provider_survives_a_change_of_pepper_without_rotation() {
    let (store, rng) = (store(), MockRng::new(52));
    let before = RefreshTokenConfig {
        rotation: false,
        ..test_config()
    };
    let (plaintext, _) = issued(&store, &before, &rng, Some("sso")).await;
    let after = RefreshTokenConfig {
        hash_pepper: Some(Zeroizing::new(vec![7; RefreshTokenConfig::MIN_PEPPER_LEN])),
        previous_hash_pepper: Some(PreviousPepper::Unkeyed),
        ..before
    };

    let (_, rotated) = refreshed(&plaintext, &store, &after, &rng).await;

    assert!(rotated.is_none(), "the client keeps its token");
    let moved = store
        .find_token(&hash_token(&plaintext, after.pepper()))
        .await
        .unwrap()
        .expect("stored under the new pepper");
    assert_eq!(moved.tenant_provider.as_deref(), Some("sso"));
}

/// The session of a refresh names the tenant's provider as the login's did.
#[cfg(feature = "oauth")]
#[tokio::test]
async fn the_refreshed_session_records_the_login_through_the_tenants_provider() {
    let (store, config, rng) = (store(), test_config(), MockRng::new(53));
    let (plaintext, _) = issued(&store, &config, &rng, Some("sso")).await;

    let (session, _) = refreshed(&plaintext, &store, &config, &rng).await;

    let tenant = fixture_tenant().to_string();
    assert_eq!(
        session.custom,
        serde_json::json!({
            axess_factors::oauth::keys::LOGIN_TENANT: { "provider": "sso", "tenant": tenant }
        })
    );
}

/// A token without a provider, as every one stored before the field, gives
/// the session it gave before, and so does its child.
#[tokio::test]
async fn a_token_without_a_provider_gives_a_session_without_a_record() {
    let (store, config, rng) = (store(), test_config(), MockRng::new(54));
    let (plaintext, _) = issued(&store, &config, &rng, None).await;

    let (session, rotated) = refreshed(&plaintext, &store, &config, &rng).await;

    assert_eq!(session.custom, serde_json::Value::default());
    let (next, child) = rotated.expect("rotated");
    assert_eq!(child.tenant_provider, None);
    let (session, _) = refreshed(&next, &store, &config, &rng).await;
    assert_eq!(session.custom, serde_json::Value::default());
}
