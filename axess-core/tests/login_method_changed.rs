#![cfg(feature = "testing")]
//! A login under way is bound to the credentials it began against: one begun
//! before a factor was added cannot finish without that factor, and one whose
//! password is replaced while it finishes signs nobody in.

use axess_core::authn::error::AuthnError;
use axess_core::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, PasswordConfig, PasswordRules, ZeroizedString,
};
use axess_core::authn::service::{AuthnService, FactorOutcome};
use axess_core::authn::store::{AuthMethod, FactorStore};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::testing::{
    fixtures::{
        password_config, password_method, test_clock, test_tenant, test_user, totp_config, uid,
        user_scope,
    },
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

/// Begins a login while the method has the steps `before`, stores the method
/// again with the steps `after`, then gives the right password. Answers with
/// the outcome and with whether the session is still in a login.
async fn password_after_a_change(
    before: &[FactorKind],
    after: &[FactorKind],
) -> (Result<FactorOutcome, String>, bool) {
    let clock = test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Sample2+"))
        .with_factor(user_scope(), totp_config(SECRET));
    let method =
        |steps: &[FactorKind]| AuthMethod::sequential("main", steps.to_vec(), user_scope());
    factors
        .save_method(&user_scope(), method(before))
        .await
        .unwrap();
    let service = AuthnService::builder(identity, factors.clone())
        .with_clock(clock)
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();

    factors
        .save_method(&user_scope(), method(after))
        .await
        .unwrap();

    let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
    let outcome = match service.verify_factor(&password, &session).await {
        Ok(outcome) => Ok(outcome),
        Err(AuthnError::NoFlow) => Err("no flow".to_owned()),
        Err(other) => panic!("{other:?}"),
    };
    let in_login = session.auth_state().await.is_authenticating();
    (outcome, in_login)
}

/// A second factor added while the password was awaited: the password alone
/// must not finish the login, so the login is dropped.
#[tokio::test]
async fn a_login_begun_before_a_factor_was_added_is_dropped() {
    let (outcome, in_login) = password_after_a_change(
        &[FactorKind::Password],
        &[FactorKind::Password, FactorKind::Totp],
    )
    .await;
    assert!(
        matches!(outcome, Err(ref e) if e == "no flow"),
        "{outcome:?}"
    );
    assert!(!in_login);
}

/// A factor taken away changes the method as well.
#[tokio::test]
async fn a_login_begun_before_a_factor_was_removed_is_dropped() {
    let (outcome, in_login) = password_after_a_change(
        &[FactorKind::Password, FactorKind::Totp],
        &[FactorKind::Password],
    )
    .await;
    assert!(
        matches!(outcome, Err(ref e) if e == "no flow"),
        "{outcome:?}"
    );
    assert!(!in_login);
}

/// Storing the method again with the steps it had drops nothing.
#[tokio::test]
async fn a_method_stored_again_unchanged_keeps_the_login() {
    let steps = [FactorKind::Password];
    let (outcome, _) = password_after_a_change(&steps, &steps).await;
    assert!(
        matches!(outcome, Ok(FactorOutcome::Authenticated)),
        "{outcome:?}"
    );
}

/// A password replaced after it was checked and before the session is
/// registered: the reset could not end this session, which nothing listed
/// yet, so the login itself must notice and leave no session behind. With a
/// session registry and without one.
#[tokio::test]
async fn a_password_replaced_while_the_login_finishes_signs_nobody_in() {
    let earlier_cost = axess_factors::hash_password_with_salt_and_cost(
        "Sample2+",
        &[7u8; 16],
        axess_factors::Argon2Cost::default(),
    );
    let stored = |hash: &str| {
        FactorConfig::Password(PasswordConfig {
            hash: ZeroizedString::new(hash),
            rules: PasswordRules::default(),
            password_id: None,
        })
    };
    for listed in [false, true] {
        let clock = test_clock();
        let registry = listed
            .then(|| MemorySessionRegistry::new().with_clock(std::sync::Arc::new(clock.clone())));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice"));
        let factors = MockFactorStore::new()
            .with_factor(user_scope(), stored(&earlier_cost))
            .with_method(&uid("u1"), password_method());
        let mut builder = AuthnService::builder(identity, factors.clone())
            .with_clock(clock)
            .with_argon2_cost(axess_factors::Argon2Cost::new(20 * 1024, 2, 1).unwrap());
        if let Some(registry) = &registry {
            builder = builder.with_registry(registry.clone());
        }
        let service = builder
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let session = test_session();
        service
            .begin_login("alice", "default", &session)
            .await
            .unwrap();
        // The right password is due for a new hash, which is stored after the
        // check: the other request's password lands there instead.
        let replaced = stored(&axess_factors::generate_password_hash("Other-password-9"));
        factors.arm_cas_failures(1);
        factors.arm_concurrent_write_on_lost_swap(move |_| replaced.clone());

        let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
        let outcome = service.verify_factor(&password, &session).await;

        assert!(matches!(outcome, Err(AuthnError::NoFlow)), "{outcome:?}");
        assert!(!session.is_authenticated().await);
        if let Some(registry) = registry {
            let held = registry.active_sessions(&uid("u1")).await.unwrap();
            assert!(held.is_empty(), "{held:?}");
        }
    }
}
