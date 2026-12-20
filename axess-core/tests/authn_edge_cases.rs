#![cfg(feature = "testing")]
//! AuthnService edge cases: empty factor chains, missing flows,
//! suspended users, unknown tenants, and bare ZeroizedString / AuthnScope
//! invariants that don't fit elsewhere.

use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::{
    error::AuthnError,
    factor::{FactorCredential, FactorKind, ZeroizedString},
    service::{AuthnService, LoginOutcome},
    store::AuthMethod,
    types::{AuthnScope, EntityState, StatusDetail, User},
};
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use common::{password_config, start, test_tenant, test_user, tid, uid};

/// Empty factor chain should return InvalidCredentials from begin_login.
#[tokio::test]
async fn empty_factor_chain() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(
            AuthnScope::User {
                tenant_id: tid("t1"),
                user_id: uid("u1"),
            },
            password_config("Sample2+"),
        )
        .with_method(
            &uid("u1"),
            AuthMethod::sequential(
                "empty",
                vec![], // Empty!
                AuthnScope::User {
                    tenant_id: tid("t1"),
                    user_id: uid("u1"),
                },
            ),
        );

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let outcome = service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    assert!(matches!(outcome, LoginOutcome::InvalidCredentials));
}

/// verify_factor on a guest session should return NoFlow.
#[tokio::test]
async fn verify_factor_without_begin_returns_no_flow() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let result = service
        .verify_factor(
            &FactorCredential::Password(ZeroizedString::new("x")),
            &session,
        )
        .await;
    assert!(matches!(result, Err(AuthnError::NoFlow)));
}

/// prepare_factor on a guest session should return NoFlow.
#[tokio::test]
async fn prepare_factor_without_begin_returns_no_flow() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let result = service.prepare_factor(&session).await;
    assert!(matches!(result, Err(AuthnError::NoFlow)));
}

/// Suspended user cannot login, and is answered as an unknown identifier
/// is: the suspension is in the audit row, not in the outcome.
#[tokio::test]
async fn suspended_user_cannot_login() {
    let clock = common::test_clock();
    let now = start();
    let suspended_user = User {
        id: uid("u1"),
        tenant_id: tid("t1"),
        identifier: "alice".into(),
        display_name: "Alice".into(),
        status: EntityState::Suspended(StatusDetail::administrative("test", now)),
        webauthn_id: None,
        created_by: axess_core::authn::ids::UserId::system(),
        created_at: now,
        updated_by: axess_core::authn::ids::UserId::system(),
        updated_at: now,
    };
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(suspended_user);
    let factors = MockFactorStore::new()
        .with_factor(
            AuthnScope::User {
                tenant_id: tid("t1"),
                user_id: uid("u1"),
            },
            password_config("Sample2+"),
        )
        .with_method(
            &uid("u1"),
            AuthMethod::sequential(
                "password",
                vec![FactorKind::Password],
                AuthnScope::User {
                    tenant_id: tid("t1"),
                    user_id: uid("u1"),
                },
            ),
        );

    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    let outcome = service.begin_login("alice", "default", &session).await;
    assert!(
        matches!(outcome, Ok(LoginOutcome::InvalidCredentials)),
        "{outcome:?}"
    );
    assert!(!session.is_authenticated().await);
}

/// An unknown tenant must be indistinguishable from a known tenant whose
/// credentials are wrong.
///
/// This asserts the property rather than the variant. The previous version
/// pinned `Err(AuthnError::NotActive(_))`, which was the leak: that variant
/// maps to 403 "account not active" while a bad password yields
/// `Ok(LoginOutcome::InvalidCredentials)`, so an attacker could separate
/// "no such tenant" from "wrong password" on the status code alone.
///
/// Comparing the two paths is what makes this a real check: asserting one
/// variant in isolation would still pass if the other path changed to match
/// it for the wrong reason.
#[tokio::test]
async fn unknown_tenant_is_indistinguishable_from_bad_credentials() {
    let clock = common::test_clock();
    let session = test_session();

    // No tenants at all.
    let unknown_tenant = AuthnService::builder(
        MockIdentityStore::new().with_clock(clock.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()))
    .begin_login("alice", "nonexistent", &session)
    .await;

    // A tenant that exists, but no matching user.
    let known_tenant = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()))
    .begin_login("alice", "default", &session)
    .await;

    assert!(
        matches!(unknown_tenant, Ok(LoginOutcome::InvalidCredentials)),
        "an unknown tenant must not surface a distinct error, got {unknown_tenant:?}"
    );
    assert!(
        matches!(known_tenant, Ok(LoginOutcome::InvalidCredentials)),
        "control: a known tenant with no such user is InvalidCredentials, got {known_tenant:?}"
    );
}

/// SessionId display/parse round-trip.
#[test]
fn session_id_display_parse_roundtrip() {
    use axess_core::session::id::SessionId;
    use axess_core::testing::MockRng;

    let rng = MockRng::new(999);
    let id = SessionId::new(&rng);
    let s = id.to_string();
    let parsed: SessionId = s.parse().unwrap();
    assert_eq!(id, parsed);
}

/// ZeroizedString hides content in Debug output.
#[test]
fn zeroized_string_debug_hides_content() {
    let secret = ZeroizedString::new("super-secret");
    let debug = format!("{:?}", secret);
    assert!(!debug.contains("super-secret"));
    assert!(debug.contains("***"));
}

/// AuthnScope::key() produces distinct keys for each variant.
#[test]
fn authn_scope_keys_are_distinct() {
    let system = AuthnScope::System;
    let tenant = AuthnScope::Tenant(tid("t1"));
    let user = AuthnScope::User {
        tenant_id: tid("t1"),
        user_id: uid("u1"),
    };

    assert_ne!(system.key(), tenant.key());
    assert_ne!(tenant.key(), user.key());
    assert_ne!(system.key(), user.key());
}
