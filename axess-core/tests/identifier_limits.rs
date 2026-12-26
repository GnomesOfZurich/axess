#![cfg(feature = "testing")]
//! The length limits a login and a password reset put on what they are asked
//! for. The store of each case holds the account under exactly the names it
//! is asked by, so nothing but the limit can refuse it.

use axess_core::testing::fixtures as common;

use axess_core::authn::factor::FactorKind;
use axess_core::authn::service::{AuthnService, LoginOutcome};
use axess_core::authn::store::AuthMethod;
use axess_core::authn::types::{Tenant, User};
use axess_core::authn::{AuditContext, RequestAudit, RequestAuthnService};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_core::validation::MAX_IDENTIFIER_BYTES;
use common::{password_config, test_tenant, test_user, uid, user_scope};
use std::time::Duration;

fn service(
    identifier: &str,
    tenant_identifier: &str,
) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(Tenant {
            identifier: tenant_identifier.into(),
            ..test_tenant()
        })
        .with_user(User {
            identifier: identifier.into(),
            ..test_user("u1", "alice")
        });
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_method(
            &uid("u1"),
            AuthMethod::sequential("password", vec![FactorKind::Password], user_scope()),
        );
    AuthnService::builder(identity, factors)
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

/// Identifier, tenant identifier and whether the two are within the limits.
fn cases() -> [(String, String, bool); 7] {
    let longest = "a".repeat(MAX_IDENTIFIER_BYTES);
    let too_long = "a".repeat(MAX_IDENTIFIER_BYTES + 1);
    [
        ("alice".to_owned(), "default".to_owned(), true),
        (longest.clone(), "default".to_owned(), true),
        ("alice".to_owned(), longest, true),
        (too_long.clone(), "default".to_owned(), false),
        ("alice".to_owned(), too_long, false),
        (String::new(), "default".to_owned(), false),
        ("alice".to_owned(), String::new(), false),
    ]
}

#[tokio::test]
async fn a_reset_is_begun_only_for_names_within_the_limits() {
    for (identifier, tenant, admitted) in cases() {
        let token = service(&identifier, &tenant)
            .begin_password_reset(&identifier, &tenant, Duration::from_secs(300))
            .await
            .unwrap();
        let lengths = (identifier.len(), tenant.len());
        assert_eq!(token.is_some(), admitted, "{lengths:?}");
    }
}

#[tokio::test]
async fn a_login_is_begun_only_for_names_within_the_limits() {
    for (identifier, tenant, admitted) in cases() {
        let outcome = service(&identifier, &tenant)
            .begin_login(&identifier, &tenant, &test_session())
            .await
            .unwrap();
        let begun = matches!(outcome, LoginOutcome::FactorRequired(FactorKind::Password));
        let refused = matches!(outcome, LoginOutcome::InvalidCredentials);
        let lengths = (identifier.len(), tenant.len());
        assert_eq!((begun, refused), (admitted, !admitted), "{lengths:?}");
    }
}
