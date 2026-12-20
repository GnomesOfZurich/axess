//! `in_memory_backend_tests`: the unit tests of `in_memory_backend.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

//! Drive each delegation through observable behavior so that a
//! `Default::default()` / `Ok(None)` / `Ok(())` mutation at the
//! wrapper level changes a downstream assertion.
use super::*;
use crate::authn::event::{AuthEvent, AuthEventBuilder, AuthEventStatus, AuthEventType};
use crate::authn::store::IdentityPasswordHistory;
use crate::authn::store::{IdentityAdmin, IdentityAuthnLog, IdentityLookup, IdentityPasswordReset};
use crate::authn::types::StatusDetail;
use crate::session::id::{SessionId, SessionKey};
use axess_clock::Clock as _;
use axess_clock::Timestamp;
use axess_clock::testing::Shift;

fn t() -> TenantId {
    axess_identity::testing::tenant("default")
}

fn u() -> UserId {
    axess_identity::testing::user("alice")
}

fn user_scope() -> AuthnScope {
    AuthnScope::User {
        tenant_id: t(),
        user_id: u(),
    }
}

fn populated_backend() -> InMemoryBackend {
    InMemoryBackend::new()
        .with_default_tenant("default", "Default Tenant")
        .with_user_password("alice", "default", "Sample2+")
}

#[tokio::test]
async fn with_default_tenant_persists_through_find_tenant_and_default_tenant() {
    // Kills `with_default_tenant -> Default::default()` (which
    // would erase the tenant and produce an empty backend).
    let backend = InMemoryBackend::new().with_default_tenant("default", "Default Tenant");
    let found = backend.find_tenant("default").await.unwrap();
    assert!(
        found.is_some(),
        "find_tenant must surface the registered tenant"
    );
    let default = backend.default_tenant().await.unwrap();
    assert_eq!(default.id, t());
}

#[tokio::test]
async fn with_user_password_registers_user_factor_and_method() {
    // Kills `with_user_password -> Default::default()` plus the
    // delegations exercised below.
    let backend = populated_backend();

    // find_user / get_user; kills both `Ok(None)` mutations.
    let found = backend.find_user("alice", &t()).await.unwrap();
    assert!(found.is_some(), "find_user must locate the registered user");
    let got = backend.get_user(&u()).await.unwrap();
    assert!(got.is_some(), "get_user must locate the registered user");

    // load_factor; kills `Ok(None)` mutation.
    let factor = backend
        .load_factor(&user_scope(), FactorKind::Password)
        .await
        .unwrap();
    assert!(
        factor.is_some(),
        "load_factor must surface the seeded password factor"
    );

    // available_methods; kills `Ok(vec![])`.
    let methods = backend.available_methods(&u(), &t()).await.unwrap();
    assert!(
        methods.iter().any(|m| m.name.as_ref() == "password"),
        "available_methods must contain the seeded `password` method"
    );
}

#[tokio::test]
async fn account_status_is_active_after_registration() {
    // Kills `account_status -> Ok(Default::default())`. Default
    // for EntityState is Guest; the seeded user is Active.
    let backend = populated_backend();
    let status = backend.account_status(&u()).await.unwrap();
    assert_eq!(status, EntityState::Active);
}

#[tokio::test]
async fn record_failed_attempt_increments_and_reset_zeroes_count() {
    // Kills `record_failed_attempt -> Ok(0)` and `Ok(1)` (both
    // would give the same value across calls), and
    // `reset_failed_attempts -> Ok(())` (which would skip the
    // reset side effect; verified via the inner mock's
    // `failed_attempts_for`).
    let backend = populated_backend();
    let first = backend
        .record_failed_attempt(&u(), &crate::authn::types::LockoutPolicy::default())
        .await
        .unwrap();
    let second = backend
        .record_failed_attempt(&u(), &crate::authn::types::LockoutPolicy::default())
        .await
        .unwrap();
    assert!(
        second > first,
        "record_failed_attempt must increment (got {first} -> {second})"
    );
    assert_eq!(
        backend.identity_store().failed_attempts_for("alice"),
        second
    );

    backend.reset_failed_attempts(&u()).await.unwrap();
    assert_eq!(
        backend.identity_store().failed_attempts_for("alice"),
        0,
        "reset_failed_attempts must zero the inner counter"
    );
}

#[tokio::test]
async fn record_event_persists_to_inner_store() {
    // Kills `record_event -> Ok(())` (which would skip the side
    // effect; verified via the inner mock's `events()`).
    let backend = populated_backend();
    let event: AuthEvent =
        AuthEventBuilder::unattributed(AuthEventType::LoginAttempt, AuthEventStatus::Success)
            .build();
    backend.record_event(event).await.unwrap();
    let recorded = backend.identity_store().events();
    assert_eq!(
        recorded.len(),
        1,
        "record_event must forward to MockIdentityStore::record_event"
    );
}

#[tokio::test]
async fn create_tenant_and_create_user_persist() {
    // Kills `create_tenant -> Ok(())` and `create_user -> Ok(())`
    // (both would skip the side effect; observable via the next
    // find_tenant / get_user call).
    let backend = InMemoryBackend::new();
    let now = axess_clock::testing::MockClock::reference_time();
    let tenant = Tenant {
        id: axess_identity::testing::tenant("acme"),
        identifier: "acme".into(),
        display_name: "ACME".into(),
        status: EntityState::Active,
        created_by: UserId::system(),
        created_at: now,
        updated_by: UserId::system(),
        updated_at: now,
    };
    backend.create_tenant(tenant).await.unwrap();
    assert!(backend.find_tenant("acme").await.unwrap().is_some());

    let user = User {
        id: axess_identity::testing::user("bob"),
        tenant_id: axess_identity::testing::tenant("acme"),
        identifier: "bob".into(),
        display_name: "Bob".into(),
        status: EntityState::Active,
        webauthn_id: None,
        created_by: UserId::system(),
        created_at: now,
        updated_by: UserId::system(),
        updated_at: now,
    };
    backend.create_user(user).await.unwrap();
    assert!(
        backend
            .get_user(&axess_identity::testing::user("bob"))
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn suspend_and_activate_user_change_account_status() {
    // Kills `suspend_user -> Ok(())` and `activate_user -> Ok(())`.
    let backend = populated_backend();
    let detail =
        StatusDetail::administrative("test", axess_clock::testing::MockClock::reference_time());
    backend.suspend_user(&u(), detail).await.unwrap();
    let suspended = backend.account_status(&u()).await.unwrap();
    assert!(
        matches!(suspended, EntityState::Suspended(_)),
        "suspend_user must transition account_status (got {suspended:?})"
    );
    backend.activate_user(&u()).await.unwrap();
    assert_eq!(
        backend.account_status(&u()).await.unwrap(),
        EntityState::Active,
        "activate_user must restore Active"
    );
}

#[tokio::test]
async fn save_factor_overwrites_existing_password_factor() {
    // Kills `save_factor -> Ok(())` and `compare_and_save_factor
    // -> Ok(true)` / `Ok(false)`.
    let backend = populated_backend();
    let original = backend
        .load_factor(&user_scope(), FactorKind::Password)
        .await
        .unwrap()
        .expect("seeded factor present");

    let replacement = FactorConfig::Password(PasswordConfig {
        hash: ZeroizedString::new("REPLACEMENT-HASH"),
        rules: PasswordRules::default(),
        password_id: None,
    });
    backend
        .save_factor(&user_scope(), replacement.clone())
        .await
        .unwrap();

    let loaded = backend
        .load_factor(&user_scope(), FactorKind::Password)
        .await
        .unwrap()
        .expect("factor present after save");
    match loaded {
        FactorConfig::Password(ref pc) => {
            assert_eq!(&*pc.hash, "REPLACEMENT-HASH", "save_factor must overwrite");
        }
        _ => panic!("expected Password factor"),
    }

    // CAS: prior matches loaded, update to a third value should succeed.
    let next = FactorConfig::Password(PasswordConfig {
        hash: ZeroizedString::new("CAS-WIN"),
        rules: PasswordRules::default(),
        password_id: None,
    });
    let cas_ok = backend
        .compare_and_save_factor(&user_scope(), &loaded, next.clone())
        .await
        .unwrap();
    assert!(cas_ok, "compare_and_save with matching prior must succeed");

    // CAS: prior is now stale (matches `loaded`, not the latest),
    // so this must fail.
    let losing = FactorConfig::Password(PasswordConfig {
        hash: ZeroizedString::new("CAS-LOSE"),
        rules: PasswordRules::default(),
        password_id: None,
    });
    let cas_fail = backend
        .compare_and_save_factor(&user_scope(), &original, losing)
        .await
        .unwrap();
    assert!(
        !cas_fail,
        "compare_and_save with stale prior must NOT succeed"
    );
}

#[tokio::test]
async fn save_method_remove_method_and_set_enabled_drive_available_methods() {
    // Kills `save_method -> Ok(())`, `remove_method -> Ok(())`,
    // and `set_method_enabled -> Ok(true|false)`.
    //
    // `MockFactorStore` rejects `AuthnScope::System` for these
    // CRUD calls (returns `InvalidSystemMethod`). User-scope and
    // Tenant-scope rows are stored in a separate `scoped_methods`
    // map and surface alongside the seeded user-id-keyed methods
    // in `available_methods`.
    let backend = populated_backend();

    let scope = user_scope();
    let totp = AuthMethod::sequential("totp", vec![FactorKind::Totp], scope.clone());

    backend.save_method(&scope, totp).await.unwrap();
    let methods = backend.available_methods(&u(), &t()).await.unwrap();
    assert!(
        methods.iter().any(|m| m.name.as_ref() == "totp"),
        "save_method must publish into available_methods (got {:?})",
        methods
            .iter()
            .map(|m| m.name.to_string())
            .collect::<Vec<_>>()
    );

    // Toggle: disable the user-scoped method, it must drop from
    // `available_methods` (filtered to enabled-only).
    let was_enabled = backend
        .set_method_enabled(&scope, "totp", false)
        .await
        .unwrap();
    assert!(
        was_enabled,
        "set_method_enabled must report the prior enabled state (true)"
    );
    let after_disable = backend.available_methods(&u(), &t()).await.unwrap();
    assert!(
        !after_disable.iter().any(|m| m.name.as_ref() == "totp"),
        "set_method_enabled(false) must drop method from available_methods"
    );

    // Re-enable.
    backend
        .set_method_enabled(&scope, "totp", true)
        .await
        .unwrap();
    let after_reenable = backend.available_methods(&u(), &t()).await.unwrap();
    assert!(
        after_reenable.iter().any(|m| m.name.as_ref() == "totp"),
        "set_method_enabled(true) must restore method to available_methods"
    );

    backend.remove_method(&scope, "totp").await.unwrap();
    let after_remove = backend.available_methods(&u(), &t()).await.unwrap();
    assert!(
        !after_remove.iter().any(|m| m.name.as_ref() == "totp"),
        "remove_method must drop the method"
    );
}

#[tokio::test]
async fn identity_store_and_factor_store_accessors_return_inner() {
    // Kills `identity_store -> Box::leak(...)` and
    // `factor_store -> Box::leak(...)`. The mutated bodies leak a
    // fresh empty store; the registered tenant / user / method
    // would not appear via those accessors.
    let backend = populated_backend();
    let identity_events_before = backend.identity_store().events();
    assert_eq!(
        identity_events_before.len(),
        0,
        "fresh backend must have no events; if mutated, accessor would still return empty (this case is informational)"
    );
    // After registering, the accessor must point at the populated
    // inner store; verify by inspecting failed_attempts_for "alice"
    // after recording an attempt (drives both delegation and the
    // accessor).
    backend
        .record_failed_attempt(&u(), &crate::authn::types::LockoutPolicy::default())
        .await
        .unwrap();
    assert_eq!(
        backend.identity_store().failed_attempts_for("alice"),
        1,
        "identity_store accessor must yield the populated MockIdentityStore"
    );

    // factor_store: confirm the seeded factor is present via the
    // accessor (kills the leak-fresh-Default mutant).
    let factor = backend
        .factor_store()
        .load_factor(&user_scope(), FactorKind::Password)
        .await
        .unwrap();
    assert!(
        factor.is_some(),
        "factor_store accessor must yield the populated MockFactorStore"
    );
}

#[tokio::test]
async fn record_password_hash_appears_in_password_history() {
    // Together kills:
    //   - `record_password_hash -> Ok(())` (skips the push; history would be empty)
    //   - `password_history     -> Ok(vec![])` (would return empty even after a push)
    //   - `password_history     -> Ok(vec![String::new()])` (would return [""])
    //   - `password_history     -> Ok(vec!["xyzzy".into()])` (would return ["xyzzy"])
    let backend = populated_backend();
    let user_id = u();

    backend
        .record_password_hash(&user_id, "argon2$first")
        .await
        .unwrap();
    backend
        .record_password_hash(&user_id, "argon2$second")
        .await
        .unwrap();

    let recent = backend.password_history(&user_id, 2).await.unwrap();
    // MockIdentityStore returns most-recent-first.
    assert_eq!(
        recent,
        vec!["argon2$second".to_string(), "argon2$first".to_string()],
        "password_history must surface both recorded hashes in reverse insertion order"
    );
}

#[tokio::test]
async fn reset_token_round_trip_through_backend() {
    // Together kills:
    //   - `store_reset_token   -> Ok(())` (skips the insert; subsequent verify would be false)
    //   - `verify_reset_token  -> Ok(true)`  (would accept a wrong hash)
    //   - `verify_reset_token  -> Ok(false)` (would reject a correct hash)
    let backend = populated_backend();
    let user_id = u();
    let token_hash = "sha256$abc123";
    let wrong_hash = "sha256$wrong";
    let expires_at = axess_clock::testing::MockClock::reference_time()
        .plus(axess_clock::SignedDuration::minutes(15));

    // Wrong hash before anything is stored; must be false.
    let pre = backend
        .verify_reset_token(
            &user_id,
            wrong_hash,
            axess_clock::testing::MockClock::reference_time(),
        )
        .await
        .unwrap();
    assert!(
        !pre,
        "verify_reset_token must be false when no token is stored"
    );

    backend
        .store_reset_token(
            &user_id,
            token_hash,
            expires_at,
            expires_at.minus(axess_clock::SignedDuration::hours(1)),
            3,
        )
        .await
        .unwrap();

    // Wrong hash against a stored token; still false (kills `Ok(true)`).
    let bad = backend
        .verify_reset_token(
            &user_id,
            wrong_hash,
            axess_clock::testing::MockClock::reference_time(),
        )
        .await
        .unwrap();
    assert!(!bad, "verify_reset_token must reject a non-matching hash");

    // Correct hash; true (kills `Ok(false)` and `store_reset_token -> Ok(())`).
    let ok = backend
        .verify_reset_token(
            &user_id,
            token_hash,
            axess_clock::testing::MockClock::reference_time(),
        )
        .await
        .unwrap();
    assert!(
        ok,
        "verify_reset_token must accept the matching hash before expiry"
    );
}

/// Records registered after `with_clock` carry the injected time, and a reset
/// token issued on that clock expires on the instant the caller passes.
#[tokio::test]
async fn with_clock_stamps_records_and_judges_reset_expiry() {
    use axess_clock::Timestamp;
    let origin = Timestamp::from_utc(2031, 3, 1, 12, 0, 0).unwrap();
    let clock = axess_clock::testing::MockClock::at(origin);
    let backend = InMemoryBackend::new()
        .with_clock(clock.clone())
        .with_default_tenant("default", "Default Tenant")
        .with_user_password("alice", "default", "Sample2+");

    let tenant = backend.find_tenant("default").await.unwrap().unwrap();
    let user = backend.get_user(&u()).await.unwrap().unwrap();
    assert_eq!(tenant.created_at, origin);
    assert_eq!(user.created_at, origin);

    backend
        .store_reset_token(
            &u(),
            "h",
            origin.plus(axess_clock::SignedDuration::minutes(10)),
            origin,
            3,
        )
        .await
        .unwrap();
    clock.advance(axess_clock::SignedDuration::minutes(10));
    assert!(
        !backend
            .verify_reset_token(&u(), "h", clock.now())
            .await
            .unwrap()
    );
}

/// Erasing a user leaves nothing a lookup can find: the row, the identifier
/// index, the factor config, the auth methods, the reset token, the password
/// history, and the user's registered session. Another user is untouched.
#[tokio::test]
async fn delete_user_erases_every_trace_and_the_session() {
    use crate::session::MemorySessionRegistry;
    use crate::session::store::SessionRegistry as _;

    let registry = MemorySessionRegistry::new();
    let backend = InMemoryBackend::new()
        .with_session_registry(registry.clone())
        .with_default_tenant("default", "Default Tenant")
        .with_user_password("alice", "default", "Sample2+")
        .with_user_password("bob", "default", "Sample2+");
    let bob = axess_identity::testing::user("bob");
    let rng = axess_rng::SystemRng;
    let session = SessionKey::of(&SessionId::new(&rng));
    let bobs_session = SessionKey::of(&SessionId::new(&rng));
    registry
        .register(&u(), &session, crate::Admission::immediate())
        .await
        .unwrap();
    registry
        .register(&bob, &bobs_session, crate::Admission::immediate())
        .await
        .unwrap();
    backend
        .record_password_hash(&u(), "old-hash")
        .await
        .unwrap();
    backend
        .store_reset_token(
            &u(),
            "h",
            axess_clock::testing::MockClock::reference_time()
                .plus(axess_clock::SignedDuration::hours(1)),
            axess_clock::testing::MockClock::reference_time(),
            3,
        )
        .await
        .unwrap();
    assert!(
        backend
            .load_factor(&user_scope(), FactorKind::Password)
            .await
            .unwrap()
            .is_some()
    );

    backend.delete_user(&u()).await.unwrap();

    assert!(backend.get_user(&u()).await.unwrap().is_none());
    assert!(backend.find_user("alice", &t()).await.unwrap().is_none());
    assert!(
        backend
            .load_factor(&user_scope(), FactorKind::Password)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        backend
            .available_methods(&u(), &t())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(backend.password_history(&u(), 10).await.unwrap().is_empty());
    assert!(
        !backend
            .verify_reset_token(&u(), "h", axess_clock::testing::MockClock::reference_time())
            .await
            .unwrap()
    );
    assert!(!registry.is_valid(&u(), &session).await.unwrap());
    assert!(registry.is_valid(&bob, &bobs_session).await.unwrap());
    assert!(backend.get_user(&bob).await.unwrap().is_some());
    assert!(matches!(
        backend.delete_user(&u()).await,
        Err(MockStoreError::NotFound)
    ));
}

/// The backend answers the tenant policies of the identity store it wraps.
/// The policy methods are required of the trait, so a backend cannot fall
/// back on permissive defaults and drop a policy set on the inner store.
#[tokio::test]
async fn the_tenant_policies_come_from_the_wrapped_store() {
    let mut backend = InMemoryBackend::new();
    backend.identity =
        backend
            .identity
            .clone()
            .with_lockout_policy(crate::authn::types::LockoutPolicy {
                max_attempts: 3,
                ..Default::default()
            });
    let tenant = axess_identity::testing::tenant("t");
    assert_eq!(backend.lockout_policy_for_tenant(&tenant).max_attempts, 3);
}

/// The backend's clock reaches the identity store, so a failed attempt is
/// stamped with it and a lockout derived from the count follows it.
#[tokio::test]
async fn the_backends_clock_stamps_failed_attempts() {
    let at = Timestamp::from_unix_seconds(1_700_000_000).expect("in range");
    let backend = InMemoryBackend::new()
        .with_clock(axess_clock::testing::MockClock::at(at))
        .with_default_tenant("default", "Default Tenant")
        .with_user_password("alice", "default", "Sample2+");
    backend
        .record_failed_attempt(&u(), &crate::authn::types::LockoutPolicy::default())
        .await
        .unwrap();
    assert_eq!(
        backend
            .failed_attempts(&u(), &crate::authn::types::LockoutPolicy::default())
            .await
            .unwrap(),
        (1, Some(at))
    );
}

/// One username in two tenants is two users: each tenant finds its own row,
/// never the other tenant's.
#[tokio::test]
async fn one_username_in_two_tenants_is_two_users() {
    let backend = InMemoryBackend::new()
        .with_default_tenant("default", "Default Tenant")
        .with_user_password("alice", "default", "Sample2+")
        .with_user_password("alice", "acme", "Acme3+pass");
    let acme = axess_identity::testing::tenant("acme");
    let here = backend
        .find_user("alice", &t())
        .await
        .unwrap()
        .expect("default alice");
    let there = backend
        .find_user("alice", &acme)
        .await
        .unwrap()
        .expect("acme alice");
    assert_eq!(here.tenant_id, t());
    assert_eq!(there.tenant_id, acme);
    assert_ne!(here.id, there.id);
    assert_eq!(here.id, u(), "the first registration keeps the label's id");
}

/// A username that already looks like a fallback id (`a@b`), registered in
/// another tenant, is not replaced when the plain name is later registered in
/// that tenant: the fallback id of `a` in tenant `b` is taken, so another one
/// is chosen and both users keep their own tenant.
#[tokio::test]
async fn a_fallback_id_never_replaces_a_user_of_another_tenant() {
    let backend = InMemoryBackend::new()
        .with_default_tenant("X", "X")
        .with_default_tenant("Y", "Y")
        .with_default_tenant("b", "b")
        .with_user_password("a", "Y", "Sample2+")
        .with_user_password("a@b", "X", "Sample2+")
        .with_user_password("a", "b", "Sample2+");
    let tenant = |name: &str| axess_identity::testing::tenant(name);
    let mut ids = std::collections::HashSet::new();
    for (identifier, home) in [("a", "Y"), ("a@b", "X"), ("a", "b")] {
        let found = backend
            .find_user(identifier, &tenant(home))
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("{identifier} in {home} is gone"));
        assert_eq!(found.tenant_id, tenant(home));
        ids.insert(found.id);
    }
    assert_eq!(ids.len(), 3, "three users, three ids");
}

/// A username whose plain id is held by another user of the same tenant,
/// because that user fell back to it, is a third user: it does not
/// overwrite the one that holds the id, password included.
#[tokio::test]
async fn a_literal_username_never_replaces_a_fallback_user_of_the_same_tenant() {
    let backend = InMemoryBackend::new()
        .with_default_tenant("Y", "Y")
        .with_default_tenant("b", "b")
        .with_user_password("a", "Y", "Sample2+")
        // Falls back to the id of "a@b", the plain id of the next user.
        .with_user_password("a", "b", "Pw1+aaaa")
        .with_user_password("a@b", "b", "Pw2+bbbb");
    let tenant = |name: &str| axess_identity::testing::tenant(name);

    let in_y = backend.find_user("a", &tenant("Y")).await.unwrap().unwrap();
    let fallback = backend.find_user("a", &tenant("b")).await.unwrap().unwrap();
    let literal = backend
        .find_user("a@b", &tenant("b"))
        .await
        .unwrap()
        .unwrap();
    let ids: std::collections::HashSet<_> = [in_y.id, fallback.id, literal.id].into();
    assert_eq!(ids.len(), 3, "three users, three ids");
    assert_eq!(fallback.identifier.as_ref(), "a");
    assert_eq!(literal.identifier.as_ref(), "a@b");

    // Each of the two has a password factor of its own.
    for user in [&fallback, &literal] {
        let scope = AuthnScope::User {
            tenant_id: tenant("b"),
            user_id: user.id,
        };
        assert!(
            backend
                .load_factor(&scope, FactorKind::Password)
                .await
                .unwrap()
                .is_some(),
            "{} has no password factor",
            user.identifier
        );
    }
}

/// The sweep of expired candidates deletes the candidates created before the
/// cut-off and ends their sessions. A candidate created at the cut-off is
/// not before it, and an active account of any age is no candidate.
#[tokio::test]
async fn candidates_created_before_the_cut_off_are_deleted_with_their_sessions() {
    use crate::session::store::SessionRegistry as _;
    let registry = crate::session::MemorySessionRegistry::new();
    let backend = InMemoryBackend::new()
        .with_default_tenant("default", "Default Tenant")
        .with_session_registry(registry.clone());
    let cut_off = axess_clock::testing::MockClock::reference_time();
    let earlier = cut_off.minus(axess_clock::SignedDuration::seconds(1));
    let id = axess_identity::testing::user;
    let account = |label: &str, status: EntityState, created_at| User {
        id: id(label),
        tenant_id: t(),
        identifier: label.into(),
        display_name: label.into(),
        status,
        webauthn_id: None,
        created_by: UserId::system(),
        created_at,
        updated_by: UserId::system(),
        updated_at: created_at,
    };
    for user in [
        account("old-candidate", EntityState::Candidate, earlier),
        account("new-candidate", EntityState::Candidate, cut_off),
        account("old-active", EntityState::Active, earlier),
    ] {
        backend.create_user(user).await.unwrap();
    }
    let session = SessionKey::of(&SessionId::new(&crate::testing::mock_random::MockRng::new(
        5,
    )));
    registry
        .register(
            &id("old-candidate"),
            &session,
            crate::Admission::immediate(),
        )
        .await
        .unwrap();

    let deleted = backend
        .delete_candidates_created_before(cut_off, 10)
        .await
        .unwrap();

    let deleted: Vec<UserId> = deleted.iter().map(|user| user.id).collect();
    assert_eq!(deleted, vec![id("old-candidate")]);
    assert!(
        backend
            .get_user(&id("old-candidate"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        backend
            .get_user(&id("new-candidate"))
            .await
            .unwrap()
            .is_some()
    );
    assert!(backend.get_user(&id("old-active")).await.unwrap().is_some());
    assert!(
        !registry
            .is_valid(&id("old-candidate"), &session)
            .await
            .unwrap(),
        "the deleted candidate's session ended"
    );
}

/// The lockout policy given to the backend is the one it serves for its
/// tenants, so a service under a profile can be handed the profile's own.
#[test]
fn with_lockout_policy_is_the_policy_served_for_a_tenant() {
    let policy = crate::authn::LockoutPolicy {
        max_attempts: 3,
        ..crate::authn::LockoutPolicy::default()
    };

    let backend = populated_backend().with_lockout_policy(policy);

    assert_eq!(backend.lockout_policy_for_tenant(&t()).max_attempts, 3);
    assert_eq!(
        populated_backend()
            .lockout_policy_for_tenant(&t())
            .max_attempts,
        crate::authn::LockoutPolicy::default().max_attempts,
        "without the call the default policy is served"
    );
}
