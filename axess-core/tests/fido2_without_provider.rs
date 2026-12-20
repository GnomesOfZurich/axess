#![cfg(all(feature = "testing", feature = "fido2"))]
//! A FIDO2 step reached on a service with no FIDO2 provider attached
//! answers as it always did and logs one error saying so, as an LDAP factor
//! with no directory does. Providers are installed and removed at run time,
//! so no build can refuse a service that has none. Its own test binary, so
//! that the capturing subscriber is the one the callsites first meet.

use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::error::AuthnError;
use axess_core::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, FactorStep, Fido2Config,
};
use axess_core::authn::service::{
    AuthnService, FactorOutcome, PrepareOutcome, RequestAuthnService,
};
use axess_core::authn::store::AuthMethod;
use axess_core::authn::types::AuthnScope;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use axess_testing::mock_tracing::PrintedLines;
use common::{session_for, test_clock, test_tenant, test_user, uid};
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

const NO_PROVIDER: &str = "no Fido2Provider is attached";

/// A service with no FIDO2 provider, for a user whose one login method is
/// a passkey and whose FIDO2 factor holds none yet.
fn service() -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    let user = test_user("u1", "alice");
    let scope = AuthnScope::User {
        tenant_id: user.tenant_id,
        user_id: user.id,
    };
    let clock = test_clock();
    let factors = MockFactorStore::new()
        .with_factor(
            scope.clone(),
            FactorConfig::Fido2(Fido2Config {
                credentials: Vec::new(),
            }),
        )
        .with_method(
            &uid("u1"),
            AuthMethod {
                name: "passkey".into(),
                steps: vec![FactorStep::Required(FactorKind::Fido2)],
                scope,
            },
        );
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(user);
    AuthnService::builder(identity, factors)
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

fn assertion() -> PublicKeyCredential {
    serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA",
                      "signature": "AAAA", "userHandle": null }
    }))
    .expect("an assertion")
}

fn attestation() -> RegisterPublicKeyCredential {
    serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" }
    }))
    .expect("an attestation")
}

/// The ERROR lines `step` logs that say no provider is attached.
async fn errors_of<T>(step: impl std::future::Future<Output = T>) -> (T, Vec<String>) {
    let printed = PrintedLines::new();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::ERROR)
        .with_writer(printed.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    let answer = step.await;
    drop(guard);
    let errors = printed
        .lines()
        .into_iter()
        .filter(|line| line.contains("ERROR") && line.contains(NO_PROVIDER))
        .collect();
    (answer, errors)
}

#[tokio::test]
async fn each_fido2_step_without_a_provider_answers_as_before_and_logs_one_error() {
    let service = service();
    let session = test_session();
    service
        .begin_login("alice", "default", &session)
        .await
        .expect("the login begins");

    let (prepared, errors) = errors_of(service.prepare_factor(&session)).await;
    assert!(
        matches!(prepared, Ok(PrepareOutcome::Ready)),
        "got {prepared:?}"
    );
    assert_eq!(errors.len(), 1, "preparing the factor: {errors:?}");
    assert!(errors[0].contains("prepare a FIDO2 factor"), "{errors:?}");

    let credential = FactorCredential::fido2_assertion(&assertion()).expect("a credential");
    let (verified, errors) = errors_of(service.verify_factor(&credential, &session)).await;
    assert!(
        matches!(verified, Ok(FactorOutcome::InvalidCredential)),
        "got {verified:?}"
    );
    assert_eq!(errors.len(), 1, "verifying the factor: {errors:?}");
    assert!(errors[0].contains("verify a FIDO2 factor"), "{errors:?}");

    let (begun, errors) = errors_of(service.begin_discoverable_login(&test_session())).await;
    assert!(matches!(begun, Err(AuthnError::NoFlow)), "got {begun:?}");
    assert_eq!(errors.len(), 1, "beginning a passkey login: {errors:?}");
    assert!(errors[0].contains("begin a passkey login"), "{errors:?}");

    let alice = test_user("u1", "alice");
    let (finished, errors) =
        errors_of(service.finish_discoverable_login(&assertion(), &alice, &[], &test_session()))
            .await;
    assert!(
        matches!(finished, Err(AuthnError::NoFlow)),
        "got {finished:?}"
    );
    assert_eq!(errors.len(), 1, "finishing a passkey login: {errors:?}");
    assert!(errors[0].contains("finish a passkey login"), "{errors:?}");

    let signed_in = session_for(&alice).await;
    let (registering, errors) =
        errors_of(service.begin_fido2_registration(&alice, &signed_in)).await;
    assert!(
        matches!(registering, Err(AuthnError::NoFlow)),
        "got {registering:?}"
    );
    assert_eq!(errors.len(), 1, "beginning a registration: {errors:?}");
    assert!(
        errors[0].contains("begin a passkey registration"),
        "{errors:?}"
    );

    let (registered, errors) =
        errors_of(service.finish_fido2_registration(&alice, &attestation(), "a key", &signed_in))
            .await;
    assert!(
        matches!(registered, Err(AuthnError::NoFlow)),
        "got {registered:?}"
    );
    assert_eq!(errors.len(), 1, "finishing a registration: {errors:?}");
    assert!(
        errors[0].contains("finish a passkey registration"),
        "{errors:?}"
    );
}
