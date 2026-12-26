//! Top-level rotation, expiry, family, and device-binding tests for
//! the `refresh` module. Lives alongside the production module so the
//! private helpers `hash_token` and `collect_family_device_targets`
//! remain in scope.

use super::test_support::{fixture_tenant, fixture_user, now, store, test_config};
use super::*;
use crate::testing::mock_random::MockRng;
use axess_clock::testing::Shift;

/// Pins the `expires_at = issued_at + ttl` invariant on freshly issued
/// tokens. `expired_token_rejected` does not pin this: a `+`-to-`-`
/// sign flip in the impl produces tokens that are immediately expired,
/// but `expired_token_rejected`'s `now >= record.expires_at` check
/// still trips on the past expiry and the test passes. This direct
/// invariant assertion closes that gap.
#[tokio::test]
async fn issued_token_expires_after_issuance() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(123);
    let ts = now();

    let (_, record) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    assert!(
        record.expires_at > axess_clock::Until::At(record.issued_at),
        "expires_at ({:?}) must be after issued_at ({}); a sign-flip in \
         build_refresh_token would invert this and silently produce \
         tokens that are dead on arrival",
        record.expires_at,
        record.issued_at,
    );
    assert_eq!(
        record.expires_at.at().unwrap().since(record.issued_at),
        SignedDuration::try_from(config.ttl).unwrap(),
        "expires_at - issued_at must equal the configured ttl exactly; \
         this pins the additive shape against an offset / multiplier \
         drift mutation"
    );
}

#[tokio::test]
async fn issue_and_refresh_roundtrip() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(42);
    let ts = now();

    let (plaintext, record) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    assert!(!plaintext.is_empty());
    assert_eq!(record.user_id, fixture_user());
    assert_eq!(record.tenant_id, fixture_tenant());
    assert!(!record.revoked);

    // Use the plaintext to refresh; should produce a new session.
    let (session, new_token) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await
        .unwrap();

    assert!(session.auth_state.is_authenticated());
    assert_eq!(
        session.auth_state.authenticated_user_id(),
        Some(&fixture_user())
    );
    // Rotation enabled; should have a new token.
    assert!(new_token.is_some());
}

#[tokio::test]
async fn expired_token_rejected() {
    let store = store();
    let config = RefreshTokenConfig {
        ttl: std::time::Duration::from_secs(1),
        ..test_config()
    };
    let rng = MockRng::new(99);
    let ts = now();

    let (plaintext, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    // Advance time past expiry.
    let future = ts.plus(SignedDuration::seconds(2));
    let result = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, future)
        .await;

    assert!(matches!(result, Err(RefreshError::Expired)));
}

#[tokio::test]
async fn revoked_token_rejected() {
    let store = store();
    let config = RefreshTokenConfig {
        rotation: false,
        ..test_config()
    };
    let rng = MockRng::new(77);
    let ts = now();

    let (plaintext, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    // Revoke it.
    revoke_refresh_token(&plaintext, &store, &config, now())
        .await
        .unwrap();

    let result = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    assert!(matches!(result, Err(RefreshError::Revoked)));
}

#[tokio::test]
async fn rotation_invalidates_old_token() {
    let store = store();
    let config = RefreshTokenConfig {
        rotation: true,
        ..test_config()
    };
    let rng = MockRng::new(55);
    let ts = now();

    let (plaintext_v1, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    // First refresh: v1 is consumed, v2 is issued.
    let (_, new_token) = Refresh::any_tenant(&plaintext_v1, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await
        .unwrap();
    let (plaintext_v2, _) = new_token.unwrap();

    // v1 should now be revoked.
    let result = Refresh::any_tenant(&plaintext_v1, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    assert!(matches!(result, Err(RefreshError::Revoked)));

    // v1 reuse triggered family revocation; v2 is also revoked (correct
    // security behavior: token theft detected → entire family invalidated).
    let result = Refresh::any_tenant(&plaintext_v2, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    assert!(matches!(result, Err(RefreshError::Revoked)));
}

/// Cover the `hash_token` pepper branch through the public
/// `issue_refresh_token`:
///
/// 1. **`Some(non_empty)` uses HMAC, not SHA-256.** A populated
///    pepper must produce a different hash than `None`.
/// 2. **Different peppers produce different hashes.** A pepper
///    rotation invalidates old hashes: confirms the HMAC key is
///    actually mixed in, not constant-folded.
///
/// An empty pepper is a configuration error and is covered in
/// `config_tests`. The shared `MockRng` seed pins the random plaintext so
/// the only thing varying between runs is the pepper.
#[tokio::test]
async fn hash_token_pepper_branch_covered() {
    let user = fixture_user();
    let tenant = fixture_tenant();
    let ts = now();
    const SEED: u64 = 0xA1FF;

    async fn hash_with(
        pepper: Option<Vec<u8>>,
        seed: u64,
        user: &UserId,
        tenant: &TenantId,
        ts: Timestamp,
    ) -> String {
        let store = store();
        let config = RefreshTokenConfig {
            hash_pepper: pepper.map(zeroize::Zeroizing::new),
            ..test_config()
        };
        let rng = MockRng::new(seed);
        let (_, record) = issue_refresh_token(
            IssueRequest {
                user_id: user,
                tenant_id: tenant,
                device_info: None,
                device_id: None,
                tenant_provider: None,
            },
            &config,
            &store,
            &rng,
            ts,
        )
        .await
        .unwrap();
        record.token_hash
    }

    let h_none = hash_with(None, SEED, &user, &tenant, ts).await;
    let h_pepper_a = hash_with(
        Some(b"pepper a, thirty-two bytes long.".to_vec()),
        SEED,
        &user,
        &tenant,
        ts,
    )
    .await;
    let h_pepper_b = hash_with(
        Some(b"pepper b, thirty-two bytes long.".to_vec()),
        SEED,
        &user,
        &tenant,
        ts,
    )
    .await;

    // (1) An empty pepper is refused by the config check (see
    // `config_tests`), so it never reaches a hash.
    // (1) Some(non_empty) must differ from None.
    assert_ne!(
        h_none, h_pepper_a,
        "Some(non-empty) pepper must take the HMAC path, not the SHA-256 fallback",
    );
    // (2) Different peppers produce different hashes.
    assert_ne!(
        h_pepper_a, h_pepper_b,
        "Different peppers must produce different HMAC outputs",
    );
}

/// Explicit multi-client threat-model test for the
/// family-revoke-on-reuse contract. The setup mirrors a real
/// stolen-refresh-token scenario:
///
/// 1. **Alice's browser** issues a refresh token (`alice_v1`) and
///    rotates it to `alice_v2` on the next call. From Alice's
///    perspective, everything is normal: `alice_v2` works.
/// 2. **Eve** has previously copied `alice_v1` (e.g. via XSS,
///    backup leak, or a logged HTTPS request). She tries to use
///    it after Alice's rotation.
/// 3. **Eve's request must fail**: `alice_v1` was rotated out
///    and is now revoked. That alone is straightforward.
/// 4. **Alice's `alice_v2` must ALSO fail**: the reuse-detection
///    contract says any reuse of a rotated-out token revokes the
///    entire family, so Alice gets logged out across every device
///    sharing this family. This is the security trade-off:
///    Alice's session dies, but Eve's stolen token is neutralised
///    and Alice will notice and re-authenticate (likely changing
///    her password while she's at it).
///
/// This duplicates `rotation_invalidates_old_token` at the
/// behaviour level on purpose: that test is named after the
/// rotation mechanic, not the threat model. This test name makes
/// the threat model findable when SOC engineers grep the codebase.
#[tokio::test]
async fn replayed_rotated_token_revokes_entire_family() {
    let store = store();
    let config = RefreshTokenConfig {
        rotation: true,
        ..test_config()
    };
    let rng = MockRng::new(0xA1);
    let ts = now();

    // Step 1: Alice issues v1.
    let (alice_v1, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    // Step 1 (cont.): Alice's browser rotates v1 → v2.
    let (_, alice_rotation) = Refresh::any_tenant(&alice_v1, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await
        .unwrap();
    let (alice_v2, _) = alice_rotation.expect("rotation must mint v2 when rotation=true");

    // Step 2 + 3: Eve replays the rotated-out v1. Must fail.
    let eve_replay = Refresh::any_tenant(&alice_v1, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    assert!(
        matches!(eve_replay, Err(RefreshError::Revoked)),
        "Eve's replay of rotated-out v1 must fail with Revoked, got {eve_replay:?}",
    );

    // Step 4: Alice's still-current v2 must ALSO fail; the family
    // is now revoked. This is the contract that distinguishes axess
    // from naive "revoke just the replayed token" implementations.
    let alice_followup = Refresh::any_tenant(&alice_v2, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    assert!(
        matches!(alice_followup, Err(RefreshError::Revoked)),
        "Alice's v2 must be invalidated by family-revoke after Eve's replay, got {alice_followup:?}",
    );
}

#[tokio::test]
async fn max_per_user_enforced() {
    let store = store();
    let config = RefreshTokenConfig {
        max_per_user: 2,
        rotation: false,
        ..test_config()
    };
    let rng = MockRng::new(10);
    let ts = now();

    // Issue 3 tokens with max_per_user = 2.
    // Use increasing timestamps so `active_tokens` ordering is deterministic.
    let t1 = ts;
    let t2 = ts.plus(SignedDuration::seconds(1));
    let t3 = ts.plus(SignedDuration::seconds(2));

    let (pt1, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        t1,
    )
    .await
    .unwrap();
    let (_, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        t2,
    )
    .await
    .unwrap();
    let (_, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        t3,
    )
    .await
    .unwrap();

    // The first token should have been auto-revoked.
    let result = Refresh::any_tenant(&pt1, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    assert!(matches!(result, Err(RefreshError::Revoked)));

    // Should have exactly 2 active tokens.
    let active = store.active_tokens(&fixture_user()).await.unwrap();
    assert_eq!(active.len(), 2);
}

#[tokio::test]
async fn revoke_user_tokens_clears_all() {
    let store = store();
    let config = RefreshTokenConfig {
        rotation: false,
        ..test_config()
    };
    let rng = MockRng::new(33);
    let ts = now();

    let (pt1, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();
    let (pt2, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    // Revoke all.
    store.revoke_user_tokens(&fixture_user()).await.unwrap();

    let result1 = Refresh::any_tenant(&pt1, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    let result2 = Refresh::any_tenant(&pt2, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;

    assert!(matches!(result1, Err(RefreshError::Revoked)));
    assert!(matches!(result2, Err(RefreshError::Revoked)));

    let active = store.active_tokens(&fixture_user()).await.unwrap();
    assert_eq!(active.len(), 0);
}

#[tokio::test]
async fn device_binding_mismatch_rejected() {
    let store = store();
    let config = RefreshTokenConfig {
        rotation: false,
        ..test_config()
    };
    let rng = MockRng::new(88);
    let ts = now();

    let (plaintext, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: Some("iPhone/16".to_string()),
            device_id: None,
            tenant_provider: None,
        },
        &config,
        &store,
        &rng,
        ts,
    )
    .await
    .unwrap();

    // Refresh from a different device.
    let result = Refresh::any_tenant(&plaintext, |_| async { true })
        .device_info(Some("Android/15"))
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await;
    assert!(matches!(result, Err(RefreshError::DeviceMismatch)));

    // Correct device works.
    let (session, _) = Refresh::any_tenant(&plaintext, |_| async { true })
        .device_info(Some("iPhone/16"))
        .without_device_check()
        .run(&store, &config, &rng, ts)
        .await
        .unwrap();
    assert!(session.auth_state.is_authenticated());
}
