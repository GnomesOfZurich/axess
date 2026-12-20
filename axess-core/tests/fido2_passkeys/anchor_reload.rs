//! An attested-passkey ceremony in flight across a reload of the FIDO2
//! provider is finished against the trust anchors the provider holds now: a
//! reload that dropped the ceremony's anchor refuses both the registration
//! and the authentication it began, and a registration's new key must verify
//! against the anchor as the reload left it.

use axess_core::testing::fixtures as common;

use super::fixture::*;
use super::soft_authenticator::SoftAuthenticator;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::error::AuthnError;
use axess_core::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, FactorStep, Fido2Config, Fido2Credential,
    Fido2Options,
};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::store::AuthMethod;
use axess_core::authn::types::AuthnScope;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore, MockStoreError};
use axess_factors::fido2::{DefaultFido2Provider, Fido2Ceremony, Fido2Key};
use axess_testing::mock_tracing::TracingCapture;
use common::{provider_admin, session_for, start, test_clock, test_tenant, test_user, uid};
use url::Url;
use webauthn_rs::prelude::*;

const RP_ID: &str = "localhost";
const ORIGIN: &str = "https://localhost:8443";

/// Two device models a trust anchor may vouch for.
const MODEL_ONE: Uuid = Uuid::from_bytes(*b"device-model-one");
const MODEL_TWO: Uuid = Uuid::from_bytes(*b"device-model-two");

fn webauthn() -> Webauthn {
    WebauthnBuilder::new(RP_ID, &Url::parse(ORIGIN).unwrap())
        .unwrap()
        .build()
        .unwrap()
}

/// A trust anchor holding one self-signed root.
fn roots() -> AttestationCaList {
    let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let der = params.self_signed(&key).unwrap().der().to_vec();
    let mut builder = AttestationCaListBuilder::new();
    builder
        .insert_device_der(&der, Uuid::nil(), "test".into(), Default::default())
        .unwrap();
    builder.build()
}

fn attested_ceremony() -> Fido2Ceremony {
    Fido2Ceremony::AttestedPasskey {
        trust_anchor: "roots".into(),
    }
}

/// Alice's attested passkey `AAAA`, registered under the anchor `roots`.
fn attested_passkey() -> Fido2Key {
    let coord = "A".repeat(43);
    let key = serde_json::from_value(serde_json::json!({
        "cred": {
            "cred_id": AAAA,
            "cred": { "type_": "ES256",
                "key": { "EC_EC2": { "curve": "SECP256R1", "x": coord, "y": coord } } },
            "counter": 1,
            "transports": null,
            "user_verified": true,
            "backup_eligible": false,
            "backup_state": false,
            "registration_policy": "required",
            "extensions": {},
            "attestation": { "data": "None", "metadata": "None" },
            "attestation_format": "none"
        }
    }))
    .expect("attested passkey fixture");
    Fido2Key::AttestedPasskey {
        key,
        trust_anchor: "roots".into(),
    }
}

/// A service whose provider holds the anchor `roots`, and whose user Alice
/// logs in with one attested-passkey step over `credentials`.
fn service_holding_roots(
    credentials: Vec<Fido2Credential>,
) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    service_holding(roots(), credentials)
}

/// [`service_holding_roots`] with `anchor` as the list of `roots`.
fn service_holding(
    anchor: AttestationCaList,
    credentials: Vec<Fido2Credential>,
) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    let user = test_user("u1", "alice");
    let scope = AuthnScope::User {
        tenant_id: user.tenant_id,
        user_id: user.id,
    };
    let clock = test_clock();
    let mut factors = MockFactorStore::new().with_method(
        &uid("u1"),
        AuthMethod {
            name: "attested-passkey".into(),
            steps: vec![FactorStep::Required(FactorKind::Fido2)],
            scope: scope.clone(),
        },
    );
    if !credentials.is_empty() {
        factors = factors.with_factor(scope, FactorConfig::Fido2(Fido2Config { credentials }));
    }
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(test_tenant())
        .with_user(user);
    AuthnService::builder(identity, factors)
        .with_clock(clock)
        .with_fido2(DefaultFido2Provider::new(webauthn()).with_trust_anchor("roots", anchor))
        .with_fido2_options(Fido2Options {
            login_ceremony: attested_ceremony(),
            ..Fido2Options::default()
        })
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

/// Replace the provider with one for the same relying party that holds no
/// trust anchor.
async fn reload_without_roots(service: &RequestAuthnService<MockIdentityStore, MockFactorStore>) {
    reload_to(service, DefaultFido2Provider::new(webauthn())).await;
}

/// Replace the provider with one for the same relying party whose `roots`
/// is `anchor`.
async fn reload_with_roots(
    service: &RequestAuthnService<MockIdentityStore, MockFactorStore>,
    anchor: AttestationCaList,
) {
    reload_to(
        service,
        DefaultFido2Provider::new(webauthn()).with_trust_anchor("roots", anchor),
    )
    .await;
}

async fn reload_to(
    service: &RequestAuthnService<MockIdentityStore, MockFactorStore>,
    provider: DefaultFido2Provider,
) {
    service
        .reload_fido2_as(&provider_admin(), async { Ok::<_, String>(provider) })
        .await
        .expect("the reload is accepted");
}

/// Alice registers the key of `authenticator` under `roots`, which holds
/// `begun_under` when the registration begins and `finished_under` after a
/// reload between the begin and the finish.
async fn register_across_reload(
    authenticator: &SoftAuthenticator,
    begun_under: AttestationCaList,
    finished_under: AttestationCaList,
) -> Result<(), AuthnError<MockStoreError>> {
    let service = service_holding(begun_under, Vec::new());
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    let challenge = service
        .begin_fido2_registration_with(&user, &session, &attested_ceremony())
        .await
        .expect("the registration begins while the anchor is held");
    reload_with_roots(&service, finished_under).await;
    let response = authenticator.register(&challenge, RP_ID, ORIGIN);
    service
        .finish_fido2_registration(&user, &response, "new", &session)
        .await
}

/// The registrations below are refused for what the reload changed, not
/// for the response: across a reload that kept the anchor, the same
/// authenticator's response finishes.
#[tokio::test]
async fn an_attested_registration_across_a_reload_that_kept_its_anchor_finishes() {
    let authenticator = SoftAuthenticator::new(MODEL_ONE);
    let result = register_across_reload(
        &authenticator,
        authenticator.anchor(&[MODEL_ONE]),
        authenticator.anchor(&[MODEL_ONE]),
    )
    .await;
    assert!(result.is_ok(), "{result:?}");
}

#[tokio::test]
async fn an_attested_registration_across_a_reload_that_replaced_its_anchors_root_is_refused() {
    let capture = TracingCapture::install();
    let authenticator = SoftAuthenticator::new(MODEL_ONE);
    let result =
        register_across_reload(&authenticator, authenticator.anchor(&[MODEL_ONE]), roots()).await;

    assert!(matches!(result, Err(AuthnError::NoFlow)), "{result:?}");
    assert!(
        capture.contains("does not verify against the trust anchor held now")
            && capture.contains("AttestationChainNotTrusted"),
        "the key is refused for the root the anchor holds now: {:?}",
        capture.events()
    );
}

#[tokio::test]
async fn an_attested_registration_across_a_reload_that_dropped_its_device_model_is_refused() {
    let capture = TracingCapture::install();
    let authenticator = SoftAuthenticator::new(MODEL_ONE);
    let result = register_across_reload(
        &authenticator,
        authenticator.anchor(&[MODEL_ONE, MODEL_TWO]),
        authenticator.anchor(&[MODEL_TWO]),
    )
    .await;

    assert!(matches!(result, Err(AuthnError::NoFlow)), "{result:?}");
    assert!(
        capture.contains("does not verify against the trust anchor held now")
            && capture.contains("AttestationUntrustedAaguid"),
        "the key is refused for the model the anchor no longer vouches for: {:?}",
        capture.events()
    );
}

#[tokio::test]
async fn an_attested_registration_begun_before_a_reload_that_dropped_its_anchor_is_refused() {
    let capture = TracingCapture::install();
    let service = service_holding_roots(Vec::new());
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    service
        .begin_fido2_registration_with(&user, &session, &attested_ceremony())
        .await
        .expect("the registration begins while the anchor is held");
    reload_without_roots(&service).await;

    let result = service
        .finish_fido2_registration(&user, &dummy_response(), "new", &session)
        .await;

    assert!(matches!(result, Err(AuthnError::NoFlow)), "{result:?}");
    assert!(
        capture.contains("MissingAttestationCaList"),
        "the finish is refused for the anchor it no longer has: {:?}",
        capture.events()
    );
}

#[tokio::test]
async fn an_attested_authentication_begun_before_a_reload_that_dropped_its_anchor_is_refused() {
    let capture = TracingCapture::install();
    let service = service_holding_roots(vec![Fido2Credential::new(
        attested_passkey(),
        "attested",
        start(),
    )]);
    let session = axess_core::testing::test_session();
    service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    service
        .prepare_factor(&session)
        .await
        .expect("the authentication begins while the anchor is held");
    reload_without_roots(&service).await;

    let assertion: PublicKeyCredential = serde_json::from_value(serde_json::json!({
        "id": AAAA, "rawId": AAAA, "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA",
                      "signature": "AAAA", "userHandle": null }
    }))
    .unwrap();
    let cred = FactorCredential::fido2_assertion(&assertion).unwrap();
    let outcome = service.verify_factor(&cred, &session).await.unwrap();

    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "{outcome:?}"
    );
    assert!(!session.is_authenticated().await);
    assert!(
        capture.contains("MissingAttestationCaList"),
        "the assertion is refused for the anchor it no longer has: {:?}",
        capture.events()
    );
}
