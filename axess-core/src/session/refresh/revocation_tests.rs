//! Revocation reasons, the absolute family lifetime, family-less tokens,
//! a logout that presents a revoked token, and tenant-scoped refresh.

use super::test_support::{SpyRefreshStore, fixture_tenant, fixture_user, now, store, test_config};
use super::*;
use crate::testing::mock_random::MockRng;
use axess_clock::testing::Shift;

async fn issue(
    store: &crate::testing::MemoryRefreshTokenStore,
    config: &RefreshTokenConfig,
    rng: &MockRng,
    at: Timestamp,
) -> (String, RefreshToken) {
    issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        config,
        store,
        rng,
        at,
    )
    .await
    .unwrap()
}

// ── absolute lifetime ───────────────────────────────────────────────────

/// A family rotated every 20 days with a 30 day ttl and a 60 day cap: every
/// child expires no later than day 60, and the first refresh at or after day
/// 60 is `Expired`. Without the cap the chain would run for ever.
#[tokio::test]
async fn max_lifetime_caps_a_family_that_rotates_before_its_ttl() {
    let store = store();
    let config = RefreshTokenConfig {
        max_lifetime: Some(std::time::Duration::from_hours(60 * 24)),
        ..test_config()
    };
    let rng = MockRng::new(11);
    let start = now();
    let end = start.plus(SignedDuration::days(60));
    let (mut plaintext, first) = issue(&store, &config, &rng, start).await;
    assert!(first.expires_at <= axess_clock::Until::At(end));

    for day in [20, 40] {
        let at = start.plus(SignedDuration::days(day));
        let (_, next) = Refresh::any_tenant(&plaintext, |_| async { true })
            .without_device_check()
            .run(&store, &config, &rng, at)
            .await
            .unwrap();
        let (next_plain, record) = next.unwrap();
        assert!(
            record.expires_at <= axess_clock::Until::At(end),
            "day {day}: expires_at {:?} passes the cap {end}",
            record.expires_at
        );
        plaintext = next_plain;
    }
    // Day 40's child would have lived to day 70 under the sliding ttl; the
    // cap clamped it to day 60.
    let (_, last) = store
        .find_token(&hash_token(&plaintext, None))
        .await
        .map(|r| ((), r.unwrap()))
        .unwrap();
    assert_eq!(last.expires_at, axess_clock::Until::At(end));

    let at_cap = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, end)
        .await;
    assert!(matches!(at_cap, Err(RefreshError::Expired)), "{at_cap:?}");
}

/// The status-checked path enforces the cap too, before the predicate runs.
#[tokio::test]
async fn max_lifetime_is_enforced_on_the_status_checked_path() {
    let store = store();
    let config = RefreshTokenConfig {
        max_lifetime: Some(std::time::Duration::from_hours(30 * 24)),
        ..test_config()
    };
    let rng = MockRng::new(12);
    let (plaintext, mut record) = issue(&store, &config, &rng, now()).await;
    // A row written before the cap existed: its own expiry is later.
    record.expires_at = axess_clock::Until::At(now().plus(SignedDuration::days(90)));
    store.store_token(&record).await.unwrap();
    let at = now().plus(SignedDuration::days(31));
    let result = Refresh::any_tenant(&plaintext, |_| async {
        panic!("the predicate must not run for an expired family")
    })
    .without_device_check()
    .run(&store, &config, &rng, at)
    .await;
    assert!(matches!(result, Err(RefreshError::Expired)), "{result:?}");
}

#[test]
fn max_lifetime_below_ttl_or_zero_is_refused() {
    let below = RefreshTokenConfig {
        max_lifetime: Some(std::time::Duration::from_hours(29 * 24)),
        ..test_config()
    };
    assert!(below.validate().is_err());
    let zero = RefreshTokenConfig {
        max_lifetime: Some(std::time::Duration::ZERO),
        ..test_config()
    };
    assert!(zero.validate().is_err());
    let ok = RefreshTokenConfig {
        max_lifetime: Some(std::time::Duration::from_hours(30 * 24)),
        ..test_config()
    };
    assert!(ok.validate().is_ok());
    assert!(test_config().validate().is_ok(), "the test config is valid");
}

// ── revocation reasons ──────────────────────────────────────────────────

/// A token the cap evicted, presented later by a stale client, is refused
/// without revoking the family it belongs to or running the compromise hook.
#[tokio::test]
async fn an_evicted_token_is_refused_without_a_family_revocation() {
    let store = store();
    let config = RefreshTokenConfig {
        max_per_user: 1,
        ..test_config()
    };
    let rng = MockRng::new(13);
    let (old_plain, old) = issue(&store, &config, &rng, now()).await;
    let (_, newer) = issue(
        &store,
        &config,
        &rng,
        now().plus(SignedDuration::seconds(1)),
    )
    .await;

    let evicted = store.find_token(&old.token_hash).await.unwrap().unwrap();
    assert_eq!(evicted.revoked_reason, Some(RevocationReason::Evicted));

    let result = Refresh::any_tenant(&old_plain, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(matches!(result, Err(RefreshError::Revoked)), "{result:?}");
    let live = store.active_tokens(&fixture_user()).await.unwrap();
    assert_eq!(live.len(), 1, "the newer login is not collateral damage");
    assert_eq!(live[0].id, newer.id);
}

/// A logged-out token presented again is refused and revokes nothing else.
#[tokio::test]
async fn a_logged_out_token_reused_does_not_revoke_its_family() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(14);
    let (plaintext, _) = issue(&store, &config, &rng, now()).await;
    let (_, rotated) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await
        .unwrap();
    let (child_plain, _) = rotated.unwrap();
    // Log out the live child; a sibling in the same family stays live.
    revoke_refresh_token(&child_plain, &store, &config, now())
        .await
        .unwrap();
    let record = store
        .find_token(&hash_token(&child_plain, None))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.revoked_reason, Some(RevocationReason::Explicit));

    let (other_plain, other) = issue(&store, &config, &rng, now()).await;
    let again = Refresh::any_tenant(&child_plain, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(matches!(again, Err(RefreshError::Revoked)));
    let still = store.find_token(&other.token_hash).await.unwrap().unwrap();
    assert!(!still.revoked, "an unrelated family is untouched");
    assert!(
        Refresh::any_tenant(&other_plain, |_| async { true })
            .without_device_check()
            .run(&store, &config, &rng, now())
            .await
            .is_ok()
    );
}

/// A rotated-out token reused after the grace window is theft; inside it, a
/// parallel refresh that revokes nothing.
#[tokio::test]
async fn reuse_inside_the_grace_window_is_concurrent_and_outside_is_theft() {
    let store = store();
    let config = RefreshTokenConfig {
        reuse_grace: std::time::Duration::from_secs(5),
        ..test_config()
    };
    let rng = MockRng::new(15);
    let (plaintext, _) = issue(&store, &config, &rng, now()).await;
    let (_, next) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await
        .unwrap();
    let (_, child) = next.unwrap();

    let soon = now().plus(SignedDuration::seconds(2));
    let parallel = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, soon)
        .await;
    assert!(
        matches!(parallel, Err(RefreshError::ConcurrentRefresh)),
        "{parallel:?}"
    );
    let child_row = store.find_token(&child.token_hash).await.unwrap().unwrap();
    assert!(!child_row.revoked, "nothing was revoked inside the grace");

    let late = now().plus(SignedDuration::seconds(30));
    let theft = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, late)
        .await;
    assert!(matches!(theft, Err(RefreshError::Revoked)), "{theft:?}");
    let child_row = store.find_token(&child.token_hash).await.unwrap().unwrap();
    assert!(child_row.revoked, "the family is revoked after the grace");
}

/// The grace window tolerates clock skew: a rotation stamped by a node whose
/// clock runs ahead of this one's puts `revoked_at` in this node's future,
/// and a reuse that close to it is still a parallel refresh, not theft.
#[tokio::test]
async fn reuse_inside_the_grace_window_is_concurrent_when_the_rotation_is_stamped_ahead() {
    let store = store();
    let config = RefreshTokenConfig {
        reuse_grace: std::time::Duration::from_secs(5),
        ..test_config()
    };
    let rng = MockRng::new(17);
    let (plaintext, _) = issue(&store, &config, &rng, now()).await;
    // The other node, 3 s ahead, rotates the token.
    let ahead = now().plus(SignedDuration::seconds(3));
    let (_, next) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, ahead)
        .await
        .unwrap();
    let (_, child) = next.unwrap();
    let parent_row = store.find_token(&child.token_hash).await.unwrap().unwrap();
    assert!(!parent_row.revoked, "the child is live before the reuse");

    // This node, at its own `now`, sees the rotation 3 s in the future.
    let parallel = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(
        matches!(parallel, Err(RefreshError::ConcurrentRefresh)),
        "a rotation stamped 3 s ahead is inside a 5 s grace: {parallel:?}"
    );
    let child_row = store.find_token(&child.token_hash).await.unwrap().unwrap();
    assert!(!child_row.revoked, "nothing was revoked: skew is not theft");

    // Beyond the window in that direction it is theft, as it is behind.
    let far_ahead = now().minus(SignedDuration::seconds(30));
    let theft = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, far_ahead)
        .await;
    assert!(matches!(theft, Err(RefreshError::Revoked)), "{theft:?}");
}

/// With the default (zero) grace, any reuse of a rotated token is theft.
#[tokio::test]
async fn default_grace_treats_an_immediate_reuse_as_theft() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(16);
    let (plaintext, _) = issue(&store, &config, &rng, now()).await;
    let (_, next) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await
        .unwrap();
    let (_, child) = next.unwrap();
    let again = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(matches!(again, Err(RefreshError::Revoked)));
    assert!(
        store
            .find_token(&child.token_hash)
            .await
            .unwrap()
            .unwrap()
            .revoked
    );
}

#[test]
fn revocation_reason_spellings_round_trip() {
    for reason in [
        RevocationReason::Rotated,
        RevocationReason::Explicit,
        RevocationReason::Evicted,
        RevocationReason::Compromise,
        RevocationReason::Device,
    ] {
        assert_eq!(RevocationReason::parse(reason.as_str()), Some(reason));
    }
    assert_eq!(RevocationReason::parse("nonsense"), None);
}

// ── family-less tokens ──────────────────────────────────────────────────

/// A token stored without a family (a row from before families existed)
/// rotates into a child whose family is the parent's id, and reusing the
/// parent revokes that child. Before, the reuse revoked nothing.
#[tokio::test]
async fn reuse_of_a_family_less_token_revokes_its_descendants() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(17);
    let (plaintext, mut legacy) = issue(&store, &config, &rng, now()).await;
    legacy.family_id = None;
    store.store_token(&legacy).await.unwrap();

    let (_, next) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await
        .unwrap();
    let (_, child) = next.unwrap();
    assert_eq!(
        child.family_id.map(|f| f.to_string()),
        Some(legacy.id.to_string()),
        "the child's family is the parent's id"
    );

    let reuse = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(matches!(reuse, Err(RefreshError::Revoked)));
    assert!(
        store
            .find_token(&child.token_hash)
            .await
            .unwrap()
            .unwrap()
            .revoked,
        "the descendant of a family-less token is revoked on reuse"
    );
}

// ── tenant scope ────────────────────────────────────────────────────────

/// A token presented against another tenant is `NotFound` and is neither
/// rotated nor revoked; against its own tenant it refreshes.
#[tokio::test]
async fn refresh_in_tenant_refuses_a_foreign_token_without_rotating() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(18);
    let (plaintext, record) = issue(&store, &config, &rng, now()).await;
    let other = axess_identity::testing::tenant("tenant-2");

    let foreign = Refresh::new(&plaintext, &other, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(
        matches!(foreign, Err(RefreshError::NotFound)),
        "{foreign:?}"
    );
    let row = store.find_token(&record.token_hash).await.unwrap().unwrap();
    assert!(!row.revoked, "the foreign attempt rotated nothing");

    let status_checked = Refresh::new(&plaintext, &other, |_| async {
        panic!("the predicate must not run for a foreign tenant")
    })
    .without_device_check()
    .run(&store, &config, &rng, now())
    .await;
    assert!(matches!(status_checked, Err(RefreshError::NotFound)));

    let own = Refresh::new(&plaintext, &fixture_tenant(), |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(own.is_ok());
}

/// `any_tenant` is the named opt-out: it redeems a token of whichever tenant
/// issued it.
#[tokio::test]
async fn any_tenant_refreshes_a_token_of_whichever_tenant_issued_it() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(19);
    let (plaintext, _) = issue(&store, &config, &rng, now()).await;
    let refreshed = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(refreshed.is_ok(), "{refreshed:?}");
}

/// Logout scoped to a tenant: a token of another tenant is not found and
/// stays live; the tenant's own token is revoked as an explicit revocation.
#[tokio::test]
async fn revoke_in_tenant_refuses_a_foreign_token_and_revokes_its_own() {
    let store = store();
    let config = test_config();
    let rng = MockRng::new(19);
    let (plaintext, record) = issue(&store, &config, &rng, now()).await;
    let other = axess_identity::testing::tenant("tenant-2");

    let foreign = revoke_refresh_token_in_tenant(&plaintext, &other, &store, &config, now()).await;
    assert!(
        matches!(foreign, Err(RefreshError::NotFound)),
        "{foreign:?}"
    );
    let row = store.find_token(&record.token_hash).await.unwrap().unwrap();
    assert!(!row.revoked, "a foreign logout revokes nothing");

    revoke_refresh_token_in_tenant(&plaintext, &fixture_tenant(), &store, &config, now())
        .await
        .expect("own tenant");
    let row = store.find_token(&record.token_hash).await.unwrap().unwrap();
    assert!(row.revoked);
    assert_eq!(row.revoked_reason, Some(RevocationReason::Explicit));
}

// ── logout with a revoked token ─────────────────────────────────────────

/// A token issued at [`now`] on `store` and rotated once: the plaintext of
/// the rotated-out token, and the child that replaced it.
async fn rotated_once<S: RefreshTokenStore>(
    store: &S,
    config: &RefreshTokenConfig,
    rng: &MockRng,
) -> (String, RefreshToken) {
    let (plaintext, _) = issue_refresh_token(
        IssueRequest {
            user_id: &fixture_user(),
            tenant_id: &fixture_tenant(),
            device_info: None,
            device_id: None,
            tenant_provider: None,
        },
        config,
        store,
        rng,
        now(),
    )
    .await
    .unwrap();
    let (_, rotated) = Refresh::any_tenant(&plaintext, |_| async { true })
        .without_device_check()
        .run(store, config, rng, now())
        .await
        .unwrap();
    (plaintext, rotated.expect("rotation is on").1)
}

/// A logout that presents a rotated-out token: the chain that replaced it is
/// in someone's hands, so the family is revoked and the compromise hook runs,
/// as for the same token presented at a refresh. The logout is answered.
#[tokio::test]
async fn a_logout_with_a_rotated_out_token_revokes_the_family_and_runs_the_hook() {
    let store = SpyRefreshStore::new();
    let config = test_config();
    let rng = MockRng::new(31);
    let (rotated_out, child) = rotated_once(&store, &config, &rng).await;

    revoke_refresh_token(&rotated_out, &store, &config, now())
        .await
        .expect("the logout is answered");

    let child_row = store.find_token(&child.token_hash).await.unwrap().unwrap();
    assert!(child_row.revoked, "the newer chain was left live");
    assert_eq!(store.compromises(), 1, "the compromise hook ran once");
}

/// Inside the reuse grace the same logout is a client racing its own
/// refresh, not theft: the family is still revoked, since the user asked to
/// be signed out, and the compromise hook does not run.
#[tokio::test]
async fn a_logout_inside_the_reuse_grace_revokes_the_family_without_the_hook() {
    let store = SpyRefreshStore::new();
    let config = RefreshTokenConfig {
        reuse_grace: std::time::Duration::from_secs(5),
        ..test_config()
    };
    let rng = MockRng::new(32);
    let (rotated_out, child) = rotated_once(&store, &config, &rng).await;
    let soon = now().plus(SignedDuration::seconds(2));

    revoke_refresh_token(&rotated_out, &store, &config, soon)
        .await
        .expect("the logout is answered");

    let child_row = store.find_token(&child.token_hash).await.unwrap().unwrap();
    assert!(child_row.revoked, "the newer chain was left live");
    assert_eq!(store.compromises(), 0, "a racing client is not theft");
}

/// A logout that presents a token revoked for any other reason (a logout, an
/// eviction, a family revocation, its device) writes nothing: a live token
/// of the same family stays live, the hook does not run, and the token keeps
/// the reason it was revoked for.
#[tokio::test]
async fn a_logout_with_a_token_revoked_on_purpose_writes_nothing() {
    for reason in [
        RevocationReason::Explicit,
        RevocationReason::Evicted,
        RevocationReason::Compromise,
        RevocationReason::Device,
    ] {
        let store = SpyRefreshStore::new();
        let config = test_config();
        let rng = MockRng::new(33);
        let (user, tenant) = (fixture_user(), fixture_tenant());
        let request = || IssueRequest {
            user_id: &user,
            tenant_id: &tenant,
            device_info: None,
            device_id: None,
            tenant_provider: None,
        };
        let (plaintext, mut revoked) = issue_refresh_token(request(), &config, &store, &rng, now())
            .await
            .unwrap();
        let (_, mut sibling) = issue_refresh_token(request(), &config, &store, &rng, now())
            .await
            .unwrap();
        sibling.family_id = revoked.family_id;
        store.store_token(&sibling).await.unwrap();
        revoked.revoked = true;
        revoked.revoked_reason = Some(reason);
        revoked.revoked_at = Some(now());
        store.store_token(&revoked).await.unwrap();

        revoke_refresh_token(&plaintext, &store, &config, now())
            .await
            .expect("the logout is answered");

        let sibling_row = store
            .find_token(&sibling.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert!(!sibling_row.revoked, "{reason:?}: the family was revoked");
        assert_eq!(store.compromises(), 0, "{reason:?}: the hook ran");
        let row = store
            .find_token(&revoked.token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(row.revoked_reason, Some(reason));
    }
}

/// A refresh that rotates the token after a logout loaded it and before the
/// logout revokes it leaves the logout's write nothing to change. The logout
/// reads the row again and answers the rotation as it answers a rotated-out
/// token presented, so the chain that replaced the token does not outlive
/// the logout: outside the reuse grace the hook runs, inside it not.
#[tokio::test]
async fn a_logout_racing_a_refresh_of_its_token_revokes_the_new_chain() {
    for (grace, hooks) in [
        (std::time::Duration::ZERO, 1),
        (std::time::Duration::from_secs(5), 0),
    ] {
        let spy = SpyRefreshStore::new();
        let config = RefreshTokenConfig {
            reuse_grace: grace,
            ..test_config()
        };
        let rng = MockRng::new(36);
        let (user, tenant) = (fixture_user(), fixture_tenant());
        let request = || IssueRequest {
            user_id: &user,
            tenant_id: &tenant,
            device_info: None,
            device_id: None,
            tenant_provider: None,
        };
        let (plaintext, record) = issue_refresh_token(request(), &config, &spy, &rng, now())
            .await
            .unwrap();
        // The child the racing refresh stores, in the token's family.
        let (_, mut child) = issue_refresh_token(request(), &config, &store(), &rng, now())
            .await
            .unwrap();
        child.family_id = record.family_id;
        spy.rotate_before_next_revoke(child.clone());

        revoke_refresh_token(&plaintext, &spy, &config, now())
            .await
            .expect("the logout is answered");

        let child_row = spy.find_token(&child.token_hash).await.unwrap().unwrap();
        assert!(
            child_row.revoked,
            "grace {grace:?}: the newer chain was left live"
        );
        assert_eq!(
            spy.compromises(),
            hooks,
            "grace {grace:?}: the compromise hook"
        );
    }
}

/// The lines a capture printed at warn.
fn warnings(lines: &axess_testing::mock_tracing::LineCapture) -> Vec<String> {
    lines
        .lines()
        .into_iter()
        .filter(|line| line.contains("WARN"))
        .collect()
}

/// A warning about a token of another tenant names the token and both
/// tenants, and no printed line carries the token or its hash.
fn assert_names_both_tenants_and_no_secret(
    lines: &axess_testing::mock_tracing::LineCapture,
    record: &RefreshToken,
    plaintext: &str,
    requested: &TenantId,
) {
    let warned = warnings(lines);
    assert!(
        warned.iter().any(|line| {
            line.contains(&record.id.to_string())
                && line.contains(&record.tenant_id.to_string())
                && line.contains(&requested.to_string())
        }),
        "no warning names the token and both tenants: {warned:?}"
    );
    let text = lines.text();
    assert!(!text.contains(plaintext), "the token was logged: {text}");
    assert!(
        !text.contains(&record.token_hash),
        "the token's hash was logged: {text}"
    );
}

/// A logout naming another tenant's token leaves it as it is and says so at
/// warn, with the token's id and both tenants, and neither the token nor its
/// hash.
#[tokio::test]
async fn a_logout_naming_another_tenants_token_warns_with_both_tenants() {
    let lines = axess_testing::mock_tracing::LineCapture::install();
    let store = store();
    let config = test_config();
    let rng = MockRng::new(34);
    let (plaintext, record) = issue(&store, &config, &rng, now()).await;
    let other = axess_identity::testing::tenant("tenant-2");

    let foreign = revoke_refresh_token_in_tenant(&plaintext, &other, &store, &config, now()).await;
    assert!(
        matches!(foreign, Err(RefreshError::NotFound)),
        "{foreign:?}"
    );
    let row = store.find_token(&record.token_hash).await.unwrap().unwrap();
    assert!(!row.revoked, "a foreign logout revokes nothing");
    assert_names_both_tenants_and_no_secret(&lines, &record, &plaintext, &other);
    drop(lines);
}

/// A refresh naming another tenant's token says so at warn too: the token's
/// id and both tenants, and no secret.
#[tokio::test]
async fn a_refresh_naming_another_tenants_token_warns_with_both_tenants() {
    let lines = axess_testing::mock_tracing::LineCapture::install();
    let store = store();
    let config = test_config();
    let rng = MockRng::new(35);
    let (plaintext, record) = issue(&store, &config, &rng, now()).await;
    let other = axess_identity::testing::tenant("tenant-2");

    let foreign = Refresh::new(&plaintext, &other, |_| async { true })
        .without_device_check()
        .run(&store, &config, &rng, now())
        .await;
    assert!(
        matches!(foreign, Err(RefreshError::NotFound)),
        "{foreign:?}"
    );
    assert_names_both_tenants_and_no_secret(&lines, &record, &plaintext, &other);
    drop(lines);
}

/// An ordinary logout revokes its token and warns of nothing: the read after
/// the write finds the logout's own revocation, which is not the rotation of
/// a parallel refresh.
#[tokio::test]
async fn an_ordinary_logout_warns_of_nothing() {
    let store = store();
    let config = test_config();
    let (plaintext, record) = issue(&store, &config, &MockRng::new(37), now()).await;

    let lines = axess_testing::mock_tracing::LineCapture::install();
    revoke_refresh_token(&plaintext, &store, &config, now())
        .await
        .expect("the logout is answered");
    assert_eq!(warnings(&lines), Vec::<String>::new());
    drop(lines);

    let row = store.find_token(&record.token_hash).await.unwrap().unwrap();
    assert!(row.revoked);
}
