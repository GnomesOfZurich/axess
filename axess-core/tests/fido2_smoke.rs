#![cfg(all(feature = "testing", feature = "fido2"))]
//! FIDO2 integration smoke tests: `MockFido2Provider` failure
//! semantics, missing-provider returns `NoFlow`, and `DefaultFido2Provider`
//! stores ceremony state in the session on begin.

use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::store::IdentityLookup;
use axess_core::{
    authn::service::AuthnService,
    testing::{
        mock_authn::{MockFactorStore, MockIdentityStore},
        test_session,
    },
};
use axess_factors::fido2::{DefaultFido2Provider, Fido2Ceremony, Fido2Provider, MockFido2Provider};
use common::{session_for, test_tenant, test_user};
use url::Url;
use webauthn_rs::prelude::*;

/// MockFido2Provider returns CredentialNotFound for all ceremony operations.
/// This verifies the service handles mock errors gracefully.
#[test]
fn mock_provider_returns_errors_for_all_ceremonies() {
    let mock = MockFido2Provider::new();

    // start_registration should fail
    let reg = mock.start_registration(
        &Fido2Ceremony::Passkey,
        uuid::Uuid::new_v4(),
        "alice",
        "Alice",
        None,
    );
    assert!(reg.is_err());

    // start_authentication with empty credentials; should fail
    let auth = mock.start_authentication(&Fido2Ceremony::Passkey, &[]);
    assert!(auth.is_err());

    // start_discoverable_authentication; should fail
    let disc = mock.start_discoverable_authentication();
    assert!(disc.is_err());
}

/// Service with MockFido2Provider: begin_fido2_registration returns NoFlow
/// because the mock's start_registration fails.
#[tokio::test]
async fn service_begin_registration_with_mock_returns_error() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_fido2(MockFido2Provider::new())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = session_for(&test_user("u1", "alice")).await;
    let result = service
        .begin_fido2_registration(&test_user("u1", "alice"), &session)
        .await;

    assert!(result.is_err(), "expected error from mock provider");
}

/// Service without FIDO2 provider configured: begin_fido2_registration
/// returns NoFlow.
#[tokio::test]
async fn service_begin_registration_without_provider_returns_no_flow() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = session_for(&test_user("u1", "alice")).await;
    let result = service
        .begin_fido2_registration(&test_user("u1", "alice"), &session)
        .await;

    assert!(result.is_err(), "expected NoFlow without FIDO2 provider");
}

/// Service without FIDO2 provider: begin_discoverable_login returns NoFlow.
#[tokio::test]
async fn service_discoverable_login_without_provider_returns_no_flow() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    let result = service.begin_discoverable_login(&session).await;
    assert!(result.is_err());
}

/// Use a real DefaultFido2Provider with a test origin to verify that
/// begin_registration produces a valid challenge and stores ceremony
/// state in the session.
#[tokio::test]
async fn real_provider_begin_registration_stores_ceremony_state() {
    let clock = common::test_clock();
    let rp_origin = Url::parse("https://localhost:8443").unwrap();
    let webauthn = WebauthnBuilder::new("localhost", &rp_origin)
        .unwrap()
        .build()
        .unwrap();
    let provider = DefaultFido2Provider::new(webauthn);

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock.clone())
        .with_fido2(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = session_for(&test_user("u1", "alice")).await;
    let result = service
        .begin_fido2_registration(&test_user("u1", "alice"), &session)
        .await;

    assert!(
        result.is_ok(),
        "begin_registration should succeed: {result:?}"
    );
    let challenge_json = result.unwrap();

    assert!(
        challenge_json.is_object(),
        "challenge should be a JSON object"
    );
    assert!(
        challenge_json.get("publicKey").is_some(),
        "challenge should contain publicKey"
    );

    // Since test_user has no webauthn_id, a new one is minted and stored.
    let stored = identity
        .get_user(&test_user("u1", "alice").id)
        .await
        .unwrap()
        .and_then(|user| user.webauthn_id);
    assert!(
        stored.is_some(),
        "a webauthn_id is minted and stored for a user without one"
    );

    let reg_state = session.get_custom("axess.fido2.reg_state").await;
    assert!(
        reg_state.is_some() && !reg_state.as_ref().unwrap().is_null(),
        "registration state should be stored in session"
    );

    let ceremony_ts = session.get_custom("axess.fido2.reg_started").await;
    assert!(
        ceremony_ts.is_some() && !ceremony_ts.as_ref().unwrap().is_null(),
        "ceremony timestamp should be stored in session"
    );
}

/// Use a real DefaultFido2Provider to verify begin_authentication
/// produces a challenge when credentials exist.
#[tokio::test]
async fn real_provider_begin_discoverable_authentication() {
    let clock = common::test_clock();
    let rp_origin = Url::parse("https://localhost:8443").unwrap();
    let webauthn = WebauthnBuilder::new("localhost", &rp_origin)
        .unwrap()
        .build()
        .unwrap();
    let provider = DefaultFido2Provider::new(webauthn);

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_fido2(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    let result = service.begin_discoverable_login(&session).await;

    assert!(
        result.is_ok(),
        "begin_discoverable_login should succeed: {result:?}"
    );
    let challenge = result.unwrap();
    assert!(challenge.is_object(), "challenge should be a JSON object");

    let disc_state = session.get_custom("axess.fido2.disc_state").await;
    assert!(
        disc_state.is_some() && !disc_state.as_ref().unwrap().is_null(),
        "discoverable auth state should be stored in session"
    );
}

/// Verify that finish_fido2_registration fails gracefully when no
/// ceremony state exists (simulating an out-of-order call).
#[tokio::test]
async fn finish_registration_without_begin_returns_error() {
    let clock = common::test_clock();
    let rp_origin = Url::parse("https://localhost:8443").unwrap();
    let webauthn = WebauthnBuilder::new("localhost", &rp_origin)
        .unwrap()
        .build()
        .unwrap();
    let provider = DefaultFido2Provider::new(webauthn);

    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new();
    let service = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_fido2(provider)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = session_for(&test_user("u1", "alice")).await;

    // Construct a dummy RegisterPublicKeyCredential: it won't validate,
    // but the service should reject it before crypto validation because
    // no ceremony state exists in the session.
    let dummy_response: RegisterPublicKeyCredential = serde_json::from_value(serde_json::json!({
        "id": "AAAA",
        "rawId": "AAAA",
        "type": "public-key",
        "response": {
            "attestationObject": "AAAA",
            "clientDataJSON": "AAAA"
        }
    }))
    .unwrap();

    let result = service
        .finish_fido2_registration(
            &test_user("u1", "alice"),
            &dummy_response,
            "my-key",
            &session,
        )
        .await;

    assert!(
        result.is_err(),
        "should fail without prior begin_registration"
    );
}
