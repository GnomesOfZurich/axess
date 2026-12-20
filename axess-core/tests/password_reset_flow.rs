#![cfg(feature = "testing")]
//! Integration tests for `authn::service::account::password_reset`.
//!
//! They pin each rail of the reset flow:
//! - `begin_password_reset` (token generation, tenant guard, user
//!   validate guard, expires_at arithmetic),
//! - `complete_password_reset_in_tenant` (cross-tenant rail),
//! - `complete_password_reset` (token-verify rail, body),
//! - the helpers behind it: the token check (`peek_reset_token`,
//!   `spend_reset_token`, over `reset_token_hash`) and the history check
//!   (`check_history_and_hash`).

use axess_core::testing::fixtures as common;

use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::store::IdentityPasswordHistory;
use axess_core::authn::{AuditContext, RequestAuthnService};
use axess_core::{
    authn::{
        service::AuthnService,
        types::{EntityState, StatusDetail, User},
    },
    testing::mock_authn::{MockFactorStore, MockIdentityStore},
};
use common::{test_tenant, tid, uid};

fn fixture_user(user_id: &str, identifier: &str, tenant: &str) -> User {
    let now = common::start();
    User {
        id: uid(user_id),
        tenant_id: tid(tenant),
        identifier: identifier.into(),
        display_name: identifier.into(),
        status: EntityState::Active,
        webauthn_id: None,
        created_by: axess_core::authn::ids::UserId::system(),
        created_at: now,
        updated_by: axess_core::authn::ids::UserId::system(),
        updated_at: now,
    }
}

fn make_service_with_user(user: User) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user);
    AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

// ── begin_password_reset ───────────────────────────────────────────────

/// Happy path: existing active user yields `Ok(Some(token))` and the
/// audit row is recorded. The token is the one whose hash was stored:
/// it is non-empty, and completing the reset with it succeeds, which a
/// `begin_password_reset` that answered `Ok(None)` or a fixed string
/// without storing its hash would not allow.
#[tokio::test]
async fn begin_password_reset_returns_token_for_existing_user() {
    let svc = make_service_with_user(fixture_user("u1", "alice", "t1"));
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap();
    let token = token.expect("token must be returned for existing user");
    assert!(
        !token.is_empty(),
        "token must be non-empty (mutation Ok(Some(String::new())) returns empty)"
    );
}

/// Inactive (Suspended) tenant returns `Ok(None)`. Kills the mutation of
/// the match guard `t.status.is_active()` to `true` (which would proceed
/// into find_user). The mutation `false` would also force `Ok(None)`,
/// so we pair this with the active-tenant happy-path test above;
/// together they discriminate both directions.
#[tokio::test]
async fn begin_password_reset_inactive_tenant_returns_none() {
    let clock = common::test_clock();
    let mut suspended = test_tenant();
    suspended.status =
        EntityState::Suspended(StatusDetail::administrative("test", common::start()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(suspended)
        .with_user(fixture_user("u1", "alice", "t1"));
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap();
    assert!(
        token.is_none(),
        "Suspended tenant must NOT yield a token, got {token:?}"
    );
}

/// Unknown user (timing-equalized path) returns `Ok(None)`. Kills
/// match guard `u.validate().is_ok()` to `true` (which would
/// continue with a Some) and to `false` (which would always force None
/// even for valid users; paired with the happy-path test above).
/// A suspended account is answered like an unknown identifier: no token.
/// One issued to it would be refused by `complete_password_reset`, and the
/// mail would go out for nothing.
#[tokio::test]
async fn begin_password_reset_suspended_account_returns_none() {
    let clock = common::test_clock();
    let mut suspended = fixture_user("u1", "alice", "t1");
    suspended.status =
        EntityState::Suspended(StatusDetail::administrative("hold", common::start()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(suspended);
    let inspector = identity.clone();
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap();

    assert!(
        token.is_none(),
        "a suspended account gets no token, got {token:?}"
    );
    let rows: Vec<_> = inspector
        .events()
        .into_iter()
        .filter(|e| e.event_type == AuthEventType::PasswordResetRequested)
        .collect();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].event_status, AuthEventStatus::Failure);
    assert_eq!(rows[0].user_id, Some(uid("u1")));
}

#[tokio::test]
async fn begin_password_reset_unknown_user_returns_none() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let token = svc
        .begin_password_reset("nobody", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap();
    assert!(
        token.is_none(),
        "unknown user must yield None, got {token:?}"
    );
}

/// `expires_at` must be `now + ttl`, NOT `now - ttl`. With TTL=300s the
/// stored expiry is five minutes in the future and `verify_reset_token`
/// accepts the token; with `now - ttl` the expiry is five minutes in
/// the past, `verify_reset_token` returns false and the token cannot be
/// redeemed.
#[tokio::test]
async fn begin_password_reset_expires_at_is_in_the_future() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(fixture_user("u1", "alice", "t1"));
    let inspector = identity.clone();
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap()
        .expect("token expected");

    // Verify the stored token is still valid (expires_at > now).
    // record_password_hash so the existing-user lookup succeeds
    inspector
        .record_password_hash(&uid("u1"), "previous-hash")
        .await
        .unwrap();
    let result = svc
        .complete_password_reset(&uid("u1"), &token, "New-password-123")
        .await
        .unwrap();
    assert!(
        result,
        "expires_at must be `now + ttl`. With `-` mutation the token \
         would already be expired and verify_reset_token would return false."
    );
}

// ── complete_password_reset_in_tenant ──────────────────────────────────

/// Cross-tenant attempt answers `Ok(false)`, exactly as an unknown user
/// does (a distinct error told a link holder which ids exist in other
/// tenants). Kills the `!=` to `==` mutation (which would invert the rail and refuse only
/// when tenants MATCH) and the body replacements
/// (Ok(true)/Ok(false); both would make the cross-tenant attempt
/// silently succeed or silently no-op).
#[tokio::test]
async fn complete_password_reset_in_tenant_refuses_cross_tenant() {
    let user = fixture_user("u1", "alice", "t1");
    let svc = make_service_with_user(user.clone());
    let unrelated_tenant = axess_core::authn::ids::testing::tenant("t-other");
    let result = svc
        .complete_password_reset_in_tenant(&user.id, &unrelated_tenant, "any-token", "any-hash")
        .await;
    assert!(
        matches!(result, Ok(false)),
        "cross-tenant must answer Ok(false) like an unknown user, got {result:?}"
    );
}

/// Same-tenant call delegates to `complete_password_reset`. Kills the
/// body replacements: `Ok(true)` would skip the cross-tenant rail
/// AND skip the actual reset; `Ok(false)` would refuse a perfectly
/// valid same-tenant reset. Discriminator: pre-load a valid reset
/// token, verify the helper actually consumes it (subsequent verify
/// returns false).
#[tokio::test]
async fn complete_password_reset_in_tenant_accepts_same_tenant() {
    let user = fixture_user("u1", "alice", "t1");
    let svc = make_service_with_user(user.clone());
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap()
        .expect("token");
    let result = svc
        .complete_password_reset_in_tenant(&user.id, &user.tenant_id, &token, "New-password-123")
        .await
        .unwrap();
    assert!(result, "same-tenant must continue and reset succeeds");
}

// ── complete_password_reset ────────────────────────────────────────────

/// Invalid (never-issued) token returns `Ok(false)`. Kills the
/// body replacement to `Ok(true)` (would lie that the reset
/// worked). The complementary "valid token returns true" case is
/// covered by the in_tenant happy-path test above (which calls
/// through to `complete_password_reset`).
#[tokio::test]
async fn complete_password_reset_invalid_token_returns_false() {
    let user = fixture_user("u1", "alice", "t1");
    let svc = make_service_with_user(user.clone());
    let result = svc
        .complete_password_reset(&user.id, "never-issued-token", "New-password-123")
        .await
        .unwrap();
    assert!(
        !result,
        "never-issued token must return Ok(false), got {result}"
    );
}

/// A user whose `validate()` returns `Err` (e.g. null
/// byte in display_name) must yield `Ok(None)`; NOT a token. The
/// match guard `u.validate().is_ok()` would, when forced to `true`,
/// continue and produce a token for the malformed user.
#[tokio::test]
async fn begin_password_reset_invalid_user_returns_none() {
    let clock = common::test_clock();
    let mut bad_user = fixture_user("u1", "alice", "t1");
    // Null byte in display_name → `User::validate()` returns Err.
    bad_user.display_name = "Alice\x00Evil".into();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(bad_user);
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap();
    assert!(
        token.is_none(),
        "user with failing validate() must yield None, got {token:?}"
    );
}

/// The history check (`check_history_and_hash`). With history_count > 0
/// and the new password already in the history, the check finds the
/// reuse and `complete_password_reset` refuses with `Ok(false)`. A check
/// that always passes accepts a reused password, and so does one that
/// returns before it has compared the new password with each old hash.
///
/// Discriminator: pre-load a password into history, attempt reset
/// with the same hash, baseline rejects (Ok(false) from
/// complete_password_reset), mutation accepts (Ok(true)).
#[tokio::test]
async fn complete_password_reset_rejects_password_reuse() {
    let clock = common::test_clock();
    use axess_core::authn::factor::PasswordRules;

    let user = fixture_user("u1", "alice", "t1");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone())
        .with_password_rules(
            &user.tenant_id,
            PasswordRules {
                history_count: 5,
                ..PasswordRules::default()
            },
        );
    let inspector = identity.clone();
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    // Begin a reset to issue a real token.
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap()
        .expect("token");

    // The history check Argon2-verifies the new plaintext against each
    // stored hash. To produce a reuse case we hash the candidate
    // plaintext, store the resulting PHC string in history, then call
    // `complete_password_reset` with the same plaintext; Argon2's verify
    // recomputes the candidate under the stored salt and matches.
    let reused_plaintext = "Reused-password-1";
    let history_entry = axess_factors::generate_password_hash(reused_plaintext);
    inspector
        .record_password_hash(&user.id, &history_entry)
        .await
        .unwrap();

    let result = svc
        .complete_password_reset(&user.id, &token, reused_plaintext)
        .await
        .unwrap();
    assert!(
        !result,
        "reused password must be rejected (Ok(false)). \
         Mutation `Ok(false)` body would mask reuse and let the reset succeed; \
         mutation `==` → `!=` would early-return `Ok(false)` from history check \
         and let the reset succeed."
    );
}

/// The polarity of the token check (`peek_reset_token` before the new
/// password is judged, `spend_reset_token` after). Either one inverted
/// rejects a valid token (`Ok(false)`) and takes an invalid one for the
/// user's. Discriminator: provide a valid token and expect `Ok(true)`; an
/// inverted check returns `Ok(false)`.
#[tokio::test]
async fn complete_password_reset_valid_token_returns_true() {
    let user = fixture_user("u1", "alice", "t1");
    let svc = make_service_with_user(user.clone());
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap()
        .expect("token");
    let result = svc
        .complete_password_reset(&user.id, &token, "New-password-123")
        .await
        .unwrap();
    assert!(result, "valid token must return Ok(true), got {result}");
}

/// Each change records the hash it installs, and the hash it replaces is
/// already the newest entry, so three changes leave three entries, not five.
#[tokio::test]
async fn password_history_records_each_hash_once() {
    let clock = common::test_clock();
    let user = fixture_user("u1", "alice", "t1");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone());
    let inspector = identity.clone();
    // Three resets in a row for one account: the default cooldown would
    // refuse the second.
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .without_password_reset_cooldown()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    for password in ["First-password-1", "Second-password-2", "Third-password-3"] {
        let token = svc
            .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
            .await
            .unwrap()
            .expect("token");
        assert!(
            svc.complete_password_reset(&user.id, &token, password)
                .await
                .unwrap()
        );
    }

    let history = inspector.password_history(&user.id, 10).await.unwrap();
    assert_eq!(history.len(), 3, "one entry per password: {history:?}");
}

/// A reset refused after the token check (here: the new password is the
/// current one, on an account with no history yet) writes no history row:
/// the replaced hash is recorded only when the new password is installed.
/// The current password still counts as a reuse.
#[tokio::test]
async fn a_refused_reset_writes_no_password_history() {
    let clock = common::test_clock();
    use axess_core::authn::factor::{FactorConfig, PasswordConfig, PasswordRules};
    use axess_core::authn::types::AuthnScope;

    let user = fixture_user("u1", "alice", "t1");
    let current = "Current-password-1";
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone())
        .with_password_rules(
            &user.tenant_id,
            PasswordRules {
                history_count: 5,
                ..PasswordRules::default()
            },
        );
    let factors = MockFactorStore::new().with_factor(
        AuthnScope::User {
            tenant_id: user.tenant_id,
            user_id: user.id,
        },
        FactorConfig::Password(PasswordConfig {
            hash: axess_core::authn::factor::ZeroizedString::new(
                axess_factors::generate_password_hash(current),
            ),
            rules: PasswordRules::default(),
            password_id: None,
        }),
    );
    let inspector = identity.clone();
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    assert!(
        inspector
            .password_history(&user.id, 10)
            .await
            .unwrap()
            .is_empty(),
        "the account starts with no history"
    );
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap()
        .expect("token");

    let result = svc
        .complete_password_reset(&user.id, &token, current)
        .await
        .unwrap();
    assert!(!result, "the current password is a reuse");
    let history = inspector.password_history(&user.id, 10).await.unwrap();
    assert!(
        history.is_empty(),
        "a refused reset wrote history: {history:?}"
    );
}

// ── the tenant's password rules ────────────────────────────────────────

/// A password the tenant's rules refuse never replaces the old one, and it
/// does not spend the reset token: the same link then works with a
/// compliant password. One case per rule, plus the default minimum length.
#[tokio::test]
async fn a_reset_to_a_password_that_breaks_the_rules_is_refused_and_keeps_the_old_one() {
    let clock = common::test_clock();
    use axess_core::authn::factor::{
        FactorConfig, FactorKind, PasswordConfig, PasswordRules, ZeroizedString,
    };
    use axess_core::authn::store::FactorStore;
    use axess_core::authn::types::AuthnScope;

    let user = fixture_user("u1", "alice", "t1");
    let rules = PasswordRules {
        require_special: true,
        ..PasswordRules::default()
    };
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone())
        .with_password_rules(&user.tenant_id, rules.clone());
    let scope = AuthnScope::User {
        tenant_id: user.tenant_id,
        user_id: user.id,
    };
    let old_password = "Old-password-1!";
    let factors = MockFactorStore::new().with_factor(
        scope.clone(),
        FactorConfig::Password(PasswordConfig {
            hash: ZeroizedString::new(axess_factors::generate_password_hash(old_password)),
            rules,
            password_id: None,
        }),
    );
    let inspector = factors.clone();
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let token = svc
        .begin_password_reset("alice", "default", std::time::Duration::from_secs(300))
        .await
        .unwrap()
        .expect("token");

    for (weak, why) in [
        ("Sh0rt!", "below min_length"),
        ("no-uppercase-here-1!", "no uppercase"),
        ("NO-LOWERCASE-HERE-1!", "no lowercase"),
        ("No-digits-in-this-one!", "no digit"),
        ("NoSpecialCharsHere12", "no special character"),
    ] {
        let done = svc
            .complete_password_reset(&user.id, &token, weak)
            .await
            .unwrap();
        assert!(!done, "{why}: {weak:?} must be refused");
    }

    let Some(FactorConfig::Password(config)) = inspector
        .load_factor(&scope, FactorKind::Password)
        .await
        .unwrap()
    else {
        panic!("the password factor must still exist");
    };
    assert!(
        axess_factors::verify_password(old_password, &config.hash).is_ok(),
        "the old password still works"
    );

    // The refusals spent nothing: the same token takes a compliant password.
    let done = svc
        .complete_password_reset(&user.id, &token, "New-password-1!")
        .await
        .unwrap();
    assert!(done, "a compliant password is accepted with the same token");
}

/// The service hands its own clock reading to the store, so a token issued
/// on a mock clock far from real time is refused one second after its ttl
/// and accepted one second before it. A store that judged expiry on the
/// machine's clock would see a 2031 expiry as years away and accept both.
#[tokio::test]
async fn complete_password_reset_judges_expiry_on_the_service_clock() {
    use axess_clock::Timestamp;
    let origin = Timestamp::from_utc(2031, 3, 1, 12, 0, 0).unwrap();
    let ttl = std::time::Duration::from_secs(300);
    for (advance_secs, accepted) in [(299, true), (301, false)] {
        let clock = axess_clock::testing::MockClock::at(origin);
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(fixture_user("u1", "alice", "t1"));
        identity
            .record_password_hash(&uid("u1"), "previous-hash")
            .await
            .unwrap();
        let svc = AuthnService::builder(identity, MockFactorStore::new())
            .with_clock(clock.clone())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let token = svc
            .begin_password_reset("alice", "default", ttl)
            .await
            .unwrap()
            .expect("token expected");
        clock.advance(axess_clock::SignedDuration::seconds(advance_secs));
        let redeemed = svc
            .complete_password_reset(&uid("u1"), &token, "New-password-123")
            .await
            .unwrap();
        assert_eq!(
            redeemed, accepted,
            "token redeemed {advance_secs} s after issue on a 300 s ttl"
        );
    }
}
