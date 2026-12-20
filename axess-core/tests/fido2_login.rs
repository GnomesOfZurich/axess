#![cfg(all(feature = "testing", feature = "fido2"))]
//! A FIDO2 login authenticates only while the passkey it used is still
//! stored, and the ceremony state of each flow is single-use and separate.

use axess_core::testing::fixtures as common;

use axess_core::Clock;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::error::AuthnError;
use axess_core::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, FactorStep, Fido2Config, Fido2Credential,
    Fido2Options,
};
use axess_core::authn::service::FactorOutcome;
use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::store::{AuthMethod, FactorStore, IdentityAdmin};
use axess_core::authn::types::{AuthnScope, StatusDetail};
use axess_core::testing::{
    MockClock,
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use axess_factors::fido2::{
    DefaultFido2Provider, Fido2Authentication, Fido2Ceremony, Fido2Key, Fido2Provider,
    Fido2Registration,
};
use common::{session_for, start, test_clock, test_tenant, test_user, uid};
use url::Url;
use webauthn_rs::prelude::*;

/// URL-safe base64 of `aaaa` and `bbbb`.
const AAAA: &str = "YWFhYQ";
const BBBB: &str = "YmJiYg";

fn passkey(id: &str) -> Passkey {
    passkey_with_key(id, 'A')
}

/// A passkey with credential id `id` whose public key is built from `fill`.
fn passkey_with_key(id: &str, fill: char) -> Passkey {
    // 43 base64url characters; the last one carries only four bits.
    let coord = format!("{}A", fill.to_string().repeat(42));
    serde_json::from_value(serde_json::json!({
        "cred": {
            "cred_id": id,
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
    .expect("passkey fixture")
}

fn result_for(id: &str) -> AuthenticationResult {
    serde_json::from_value(serde_json::json!({
        "cred_id": id, "needs_update": true, "user_verified": true,
        "backup_state": false, "backup_eligible": false,
        "counter": 5, "extensions": {}
    }))
    .expect("authentication result fixture")
}

/// The WebAuthn user handle on Alice's record, and its URL-safe base64.
const ALICE_HANDLE: &[u8; 16] = b"alice-handle-001";
const ALICE_HANDLE_B64: &str = "YWxpY2UtaGFuZGxlLTAwMQ";
/// The URL-safe base64 of another account's handle, `bob-handle-00002`.
const BOB_HANDLE_B64: &str = "Ym9iLWhhbmRsZS0wMDAwMg";

/// Alice as the application resolves her from a credential id: the stored
/// user, with her WebAuthn handle.
fn alice() -> axess_core::authn::types::User {
    let mut user = test_user("u1", "alice");
    user.webauthn_id = Some(uuid::Uuid::from_bytes(*ALICE_HANDLE));
    user
}

/// An assertion carrying `user_handle`, as the authenticator returns the
/// handle it stored with the credential.
fn assertion_naming(user_handle: Option<&str>) -> PublicKeyCredential {
    serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "authenticatorData": "AAAA", "clientDataJSON": "AAAA",
                      "signature": "AAAA", "userHandle": user_handle }
    }))
    .unwrap()
}

/// An assertion by Alice's passkey, naming Alice.
fn assertion() -> PublicKeyCredential {
    assertion_naming(Some(ALICE_HANDLE_B64))
}

fn registration() -> RegisterPublicKeyCredential {
    serde_json::from_value(serde_json::json!({
        "id": "AAAA", "rawId": "AAAA", "type": "public-key",
        "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" }
    }))
    .unwrap()
}

/// Real ceremony starts; every finish step accepts anything. An assertion
/// verifies as the `AAAA` credential and a registration yields `BBBB`.
struct AcceptingProvider(DefaultFido2Provider);

impl Fido2Provider for AcceptingProvider {
    fn relying_party_id(&self) -> &str {
        self.0.relying_party_id()
    }
    fn start_authentication(
        &self,
        ceremony: &Fido2Ceremony,
        c: &[Fido2Key],
    ) -> WebauthnResult<(RequestChallengeResponse, Fido2Authentication)> {
        self.0.start_authentication(ceremony, c)
    }
    fn finish_authentication(
        &self,
        _: &PublicKeyCredential,
        _: &Fido2Authentication,
    ) -> WebauthnResult<AuthenticationResult> {
        Ok(result_for(AAAA))
    }
    fn start_registration(
        &self,
        ceremony: &Fido2Ceremony,
        id: uuid::Uuid,
        name: &str,
        display: &str,
        exclude: Option<Vec<CredentialID>>,
    ) -> WebauthnResult<(CreationChallengeResponse, Fido2Registration)> {
        self.0
            .start_registration(ceremony, id, name, display, exclude)
    }
    fn finish_registration(
        &self,
        _: &RegisterPublicKeyCredential,
        _: &Fido2Registration,
    ) -> WebauthnResult<Fido2Key> {
        Ok(passkey(BBBB).into())
    }
    fn start_discoverable_authentication(
        &self,
    ) -> WebauthnResult<(RequestChallengeResponse, DiscoverableAuthentication)> {
        self.0.start_discoverable_authentication()
    }
    fn finish_discoverable_authentication(
        &self,
        _: &PublicKeyCredential,
        _: DiscoverableAuthentication,
        keys: &[DiscoverableKey],
    ) -> WebauthnResult<AuthenticationResult> {
        // Like the real verifier: with no key to verify against, nothing verifies.
        if keys.is_empty() {
            return Err(WebauthnError::CredentialNotFound);
        }
        Ok(result_for(AAAA))
    }
}

struct Fixture {
    service: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    identity: MockIdentityStore,
    factors: MockFactorStore,
    clock: MockClock,
    scope: AuthnScope,
    stored_at: axess_clock::Timestamp,
}

/// A user with passkey `AAAA` stored (when `with_passkey`) and a
/// FIDO2-only login method.
fn fixture(with_passkey: bool) -> Fixture {
    fixture_with(
        with_passkey,
        vec![vec![FactorKind::Fido2]],
        axess_core::authn::types::EntityState::Active,
    )
}

/// As [`fixture`], with the user's login methods (each a list of required
/// factors, in order) and the tenant's status chosen by the test.
fn fixture_with(
    with_passkey: bool,
    methods: Vec<Vec<FactorKind>>,
    tenant_status: axess_core::authn::types::EntityState,
) -> Fixture {
    let steps = methods
        .into_iter()
        .map(|kinds| kinds.into_iter().map(FactorStep::Required).collect())
        .collect();
    fixture_with_steps(with_passkey, steps, tenant_status)
}

/// As [`fixture_with`], with each method given as its steps.
fn fixture_with_steps(
    with_passkey: bool,
    methods: Vec<Vec<FactorStep>>,
    tenant_status: axess_core::authn::types::EntityState,
) -> Fixture {
    let user = test_user("u1", "alice");
    let scope = AuthnScope::User {
        tenant_id: user.tenant_id,
        user_id: user.id,
    };
    let clock = test_clock();
    let stored_at = clock.now();
    let mut factors = MockFactorStore::new();
    for (n, steps) in methods.into_iter().enumerate() {
        factors = factors.with_method(
            &uid("u1"),
            AuthMethod {
                name: format!("method-{n}").into(),
                steps,
                scope: scope.clone(),
            },
        );
    }
    if with_passkey {
        factors = factors.with_factor(
            scope.clone(),
            FactorConfig::Fido2(Fido2Config {
                credentials: vec![Fido2Credential::new(passkey(AAAA), "first", stored_at)],
            }),
        );
    }
    let webauthn =
        WebauthnBuilder::new("localhost", &Url::parse("https://localhost:8443").unwrap())
            .unwrap()
            .build()
            .unwrap();
    let mut tenant = test_tenant();
    tenant.status = tenant_status;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(tenant)
        .with_user(user);
    let service = AuthnService::builder(identity.clone(), factors.clone())
        .with_fido2(AcceptingProvider(DefaultFido2Provider::new(webauthn)))
        .with_clock(clock.clone())
        .with_fido2_options(Fido2Options::default())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    Fixture {
        service,
        identity,
        factors,
        clock,
        scope,
        stored_at,
    }
}

async fn stored(f: &Fixture) -> Option<Vec<Fido2Credential>> {
    match f
        .factors
        .load_factor(&f.scope, FactorKind::Fido2)
        .await
        .unwrap()
    {
        Some(FactorConfig::Fido2(cfg)) => Some(cfg.credentials),
        _ => None,
    }
}

async fn delete_first(f: &Fixture) {
    let removed = f
        .service
        .delete_fido2_credential(
            &test_user("u1", "alice"),
            &session_for(&test_user("u1", "alice")).await,
            passkey(AAAA).cred_id(),
            0,
        )
        .await
        .unwrap();
    assert!(removed);
}

/// Begin a discoverable ceremony and hand back the caller's list, taken
/// before any deletion, as a login that started earlier would hold it.
async fn begin_discoverable(
    f: &Fixture,
    session: &axess_core::session::extractor::AuthSession,
) -> Vec<Fido2Credential> {
    f.service.begin_discoverable_login(session).await.unwrap();
    stored(f).await.unwrap_or_default()
}

#[tokio::test]
async fn a_passkey_deleted_mid_login_cannot_finish_a_discoverable_login() {
    let f = fixture(true);
    let session = test_session();
    let stale = begin_discoverable(&f, &session).await;
    delete_first(&f).await;

    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &stale, &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::InvalidAssertion), "got {err:?}");
    assert!(!session.is_authenticated().await);
    assert_eq!(f.identity.failed_attempts_for("u1"), 1);
    assert!(
        stored(&f).await.unwrap().is_empty(),
        "nothing was written back"
    );
}

/// The assertion is verified against the caller's list, so a credential
/// that carries the stored credential's id but another key (one a second
/// account registered under a copied id) must not stand in for it: the
/// stored key is the one that identifies the user.
#[tokio::test]
async fn a_caller_credential_with_the_stored_id_but_another_key_does_not_log_in() {
    let f = fixture(true);
    let session = test_session();
    f.service.begin_discoverable_login(&session).await.unwrap();
    let forged = vec![Fido2Credential::new(
        passkey_with_key(AAAA, 'B'),
        "attacker",
        f.stored_at,
    )];

    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &forged, &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::InvalidAssertion), "got {err:?}");
    assert!(!session.is_authenticated().await);
    assert_eq!(f.identity.failed_attempts_for("u1"), 1);
}

#[tokio::test]
async fn a_stored_passkey_still_finishes_a_discoverable_login_and_records_use() {
    let f = fixture(true);
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;

    f.service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap();

    assert!(session.is_authenticated().await);
    let creds = stored(&f).await.unwrap();
    assert_eq!(creds.len(), 1);
    assert!(
        creds[0].last_used_at.is_some(),
        "the used passkey records its use"
    );
}

#[tokio::test]
async fn a_user_without_a_fido2_row_gets_none_from_a_discoverable_login() {
    let f = fixture(false);
    let session = test_session();
    f.service.begin_discoverable_login(&session).await.unwrap();
    let list = vec![Fido2Credential::new(passkey(AAAA), "ghost", f.stored_at)];

    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::InvalidAssertion), "got {err:?}");
    assert!(
        stored(&f).await.is_none(),
        "no empty FIDO2 factor row is created"
    );
    assert!(!session.is_authenticated().await);
}

#[tokio::test]
async fn a_passkey_deleted_mid_login_cannot_satisfy_the_fido2_factor() {
    let f = fixture(true);
    let session = test_session();
    f.service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    f.service.prepare_factor(&session).await.unwrap();
    delete_first(&f).await;

    let cred = FactorCredential::fido2_assertion(&assertion()).unwrap();
    let outcome = f.service.verify_factor(&cred, &session).await.unwrap();

    assert!(
        matches!(
            outcome,
            axess_core::authn::service::FactorOutcome::InvalidCredential
        ),
        "got {outcome:?}"
    );
    assert!(!session.is_authenticated().await);
    assert_eq!(f.identity.failed_attempts_for("u1"), 1);
}

#[tokio::test]
async fn a_stored_passkey_still_satisfies_the_fido2_factor() {
    let f = fixture(true);
    let session = test_session();
    f.service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    f.service.prepare_factor(&session).await.unwrap();

    let cred = FactorCredential::fido2_assertion(&assertion()).unwrap();
    let outcome = f.service.verify_factor(&cred, &session).await.unwrap();

    assert!(
        matches!(
            outcome,
            axess_core::authn::service::FactorOutcome::Authenticated
        ),
        "got {outcome:?}"
    );
    assert!(session.is_authenticated().await);
}

/// The factor a person picked at a step belongs to that step: once a
/// passkey passes it, the next step of the method begins with no pick.
#[tokio::test]
async fn a_passed_fido2_step_leaves_no_factor_pick_for_the_next_step() {
    let f = fixture_with_steps(
        true,
        vec![vec![
            FactorStep::AnyOf(vec![FactorKind::Password, FactorKind::Fido2]),
            FactorStep::Required(FactorKind::Totp),
        ]],
        axess_core::authn::types::EntityState::Active,
    );
    let session = test_session();
    f.service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    f.service
        .prepare_factor_choice(&session, FactorKind::Fido2)
        .await
        .unwrap();
    assert!(
        session.get_custom("axess.factor.chosen").await.is_some(),
        "the pick is recorded for the step"
    );

    let cred = FactorCredential::fido2_assertion(&assertion()).unwrap();
    let outcome = f.service.verify_factor(&cred, &session).await.unwrap();

    assert!(
        matches!(outcome, FactorOutcome::FactorRequired(FactorKind::Totp)),
        "got {outcome:?}"
    );
    let pick = session.get_custom("axess.factor.chosen").await;
    assert!(pick.is_none(), "the passed step's pick is gone: {pick:?}");
}

/// Fill the session's custom data to within a few bytes of its limit, so
/// that no ceremony state fits.
async fn fill_custom_data(session: &axess_core::session::extractor::AuthSession) {
    for (n, size) in [60_000, 4_000, 1_000, 200, 50, 10].into_iter().enumerate() {
        let mut k = 0;
        while session
            .set_custom(format!("pad{n}_{k}"), serde_json::json!("x".repeat(size)))
            .await
        {
            k += 1;
        }
    }
}

/// A challenge handed out without the state that finishes it could never be
/// finished: when the state does not fit the session, neither flow issues one.
#[tokio::test]
async fn a_password_flow_challenge_is_refused_when_its_state_does_not_fit() {
    let f = fixture(true);
    let session = test_session();
    f.service
        .begin_login("alice", "default", &session)
        .await
        .unwrap();
    fill_custom_data(&session).await;

    let err = f.service.prepare_factor(&session).await.unwrap_err();

    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
}

#[tokio::test]
async fn a_discoverable_challenge_is_refused_when_its_state_does_not_fit() {
    let f = fixture(true);
    let session = test_session();
    fill_custom_data(&session).await;

    let err = f
        .service
        .begin_discoverable_login(&session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
}

/// A ceremony bound to a tenant that cannot store the binding must not run
/// unbound.
#[tokio::test]
async fn a_tenant_bound_challenge_is_refused_when_the_tenant_does_not_fit() {
    let f = fixture(true);
    let session = test_session();
    // The state and its stamp are stored; only the tenant is new.
    f.service.begin_discoverable_login(&session).await.unwrap();
    fill_custom_data(&session).await;

    let err = f
        .service
        .begin_discoverable_login_in_tenant(&test_user("u1", "alice").tenant_id, &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
}

/// A ceremony that cannot be timed must not start.
#[tokio::test]
async fn a_challenge_is_refused_when_its_start_time_does_not_fit() {
    let f = fixture(true);
    let session = test_session();
    f.service.begin_discoverable_login(&session).await.unwrap();
    session.remove_custom("axess.fido2.disc_started").await;
    fill_custom_data(&session).await;

    let err = f
        .service
        .begin_discoverable_login(&session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
}

#[tokio::test]
async fn a_discoverable_failure_leaves_no_ceremony_timestamp() {
    let f = fixture(true);
    let session = test_session();
    // State that is not a `DiscoverableAuthentication`, with its timestamp.
    session
        .set_custom("axess.fido2.disc_state", serde_json::json!("not a state"))
        .await;
    session
        .set_custom(
            "axess.fido2.disc_started",
            serde_json::Value::String(f.clock.now().to_rfc3339_numeric_offset()),
        )
        .await;
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &[], &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
    let ts = session.get_custom("axess.fido2.disc_started").await;
    assert!(
        ts.as_ref().is_none_or(|v| v.is_null()),
        "stamp left behind: {ts:?}"
    );

    // The failure that must record a factor failure clears the state first.
    let list = begin_discoverable(&f, &session).await;
    delete_first(&f).await;
    f.identity.arm_record_failed_attempt_failure();
    let _ = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await;
    let state = session.get_custom("axess.fido2.disc_state").await;
    let ts = session.get_custom("axess.fido2.disc_started").await;
    assert!(state.as_ref().is_none_or(|v| v.is_null()));
    assert!(
        ts.as_ref().is_none_or(|v| v.is_null()),
        "stamp left behind: {ts:?}"
    );
}

#[tokio::test]
async fn a_registration_finishes_once_and_audits_once() {
    let f = fixture(true);
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();

    f.service
        .finish_fido2_registration(&user, &registration(), "second", &session)
        .await
        .unwrap();
    let again = f
        .service
        .finish_fido2_registration(&user, &registration(), "second", &session)
        .await
        .unwrap_err();

    assert!(matches!(again, AuthnError::NoFlow), "got {again:?}");
    assert_eq!(stored(&f).await.unwrap().len(), 2);
    let setups = f
        .identity
        .events()
        .iter()
        .filter(|e| {
            matches!(
                e.event_type,
                axess_core::authn::event::AuthEventType::FactorSetup
            )
        })
        .count();
    assert_eq!(setups, 1);
}

#[tokio::test]
async fn a_registration_of_an_already_stored_passkey_is_refused_without_an_audit() {
    let f = fixture(true);
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    f.service
        .finish_fido2_registration(&user, &registration(), "second", &session)
        .await
        .unwrap();
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();

    let err = f
        .service
        .finish_fido2_registration(&user, &registration(), "again", &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
    assert_eq!(stored(&f).await.unwrap().len(), 2);
}

#[tokio::test]
async fn a_failed_registration_finish_consumes_the_state() {
    let f = fixture(true);
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    // The ceremony is live, but its state no longer parses.
    session
        .set_custom("axess.fido2.reg_state", serde_json::json!("not a state"))
        .await;
    let err = f
        .service
        .finish_fido2_registration(&user, &registration(), "x", &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
    let state = session.get_custom("axess.fido2.reg_state").await;
    assert!(
        state.as_ref().is_none_or(|v| v.is_null()),
        "state left: {state:?}"
    );
}

#[tokio::test]
async fn an_account_suspended_mid_registration_cannot_add_a_passkey() {
    let f = fixture(true);
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    f.identity
        .suspend_user(
            &user.id,
            StatusDetail::administrative("test", f.clock.now()),
        )
        .await
        .unwrap();

    let err = f
        .service
        .finish_fido2_registration(&user, &registration(), "late", &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::Locked { .. }), "got {err:?}");
    assert_eq!(stored(&f).await.unwrap().len(), 1, "no passkey was added");
}

#[tokio::test]
async fn starting_one_ceremony_does_not_refresh_another_ones_timeout() {
    let f = fixture(true);
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    // A registration left in flight, then the clock runs past the timeout.
    f.service
        .begin_fido2_registration(&user, &session)
        .await
        .unwrap();
    f.clock.advance_secs(301);
    // A different ceremony starts and stamps its own timestamp.
    f.service.begin_discoverable_login(&session).await.unwrap();

    let err = f
        .service
        .finish_fido2_registration(&user, &registration(), "late", &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::NoFlow), "got {err:?}");
    assert_eq!(
        stored(&f).await.unwrap().len(),
        1,
        "the stale registration did not complete"
    );
}

// ── The passkey login honours the user's own method and the tenant ──────────

#[tokio::test]
async fn a_passkey_only_method_ends_authenticated_with_the_passkey_recorded() {
    let f = fixture(true);
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let outcome = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap();
    assert!(
        matches!(outcome, FactorOutcome::Authenticated),
        "{outcome:?}"
    );
    match session.auth_state().await {
        axess_core::session::data::AuthState::Authenticated {
            factors_completed, ..
        } => assert_eq!(
            factors_completed
                .iter()
                .map(|(kind, _)| kind.clone())
                .collect::<Vec<_>>(),
            vec![FactorKind::Fido2]
        ),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_password_then_passkey_method_is_not_satisfied_by_the_passkey_alone() {
    let f = fixture_with(
        true,
        vec![vec![FactorKind::Password, FactorKind::Fido2]],
        axess_core::authn::types::EntityState::Active,
    );
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::NoFlow), "{err:?}");
    assert!(!session.is_authenticated().await);
}

/// A passkey-first method whose second step offers no factor is skipped
/// whole: the passkey must not end a login that needs one more step.
#[tokio::test]
async fn a_passkey_first_method_with_an_empty_choice_is_never_shortened() {
    let f = fixture_with_steps(
        true,
        vec![vec![
            FactorStep::Required(FactorKind::Fido2),
            FactorStep::AnyOf(vec![]),
        ]],
        axess_core::authn::types::EntityState::Active,
    );
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::NoFlow), "{err:?}");
    assert!(!session.is_authenticated().await);
}

#[tokio::test]
async fn a_passkey_then_more_method_continues_with_the_next_factor() {
    let f = fixture_with(
        true,
        vec![vec![FactorKind::Fido2, FactorKind::Totp]],
        axess_core::authn::types::EntityState::Active,
    );
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let outcome = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap();
    assert!(
        matches!(outcome, FactorOutcome::FactorRequired(FactorKind::Totp)),
        "{outcome:?}"
    );
    assert!(!session.is_authenticated().await);
}

#[tokio::test]
async fn a_suspended_tenant_refuses_the_passkey_login() {
    use axess_core::authn::types::{EntityState, StatusDetail};
    let f = fixture_with(
        true,
        vec![vec![FactorKind::Fido2]],
        EntityState::Suspended(StatusDetail::administrative("hold", start())),
    );
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::InvalidAssertion), "{err:?}");
    assert!(!session.is_authenticated().await);
}

#[tokio::test]
async fn a_tenant_bound_ceremony_refuses_a_user_of_another_tenant() {
    let f = fixture(true);
    let session = test_session();
    f.service
        .begin_discoverable_login_in_tenant(&axess_identity::testing::tenant("t2"), &session)
        .await
        .unwrap();
    let list = stored(&f).await.unwrap_or_default();
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::CrossTenant), "{err:?}");
    assert!(!session.is_authenticated().await);
}

/// The caller resolved `user` from the credential's user handle and may
/// carry the wrong tenant on it. The tenant of record is the store's, and it
/// must be settled before any gate runs: a gate evaluated against the
/// supplied tenant would answer for, and write audit rows against, a tenant
/// the user is not in.
#[tokio::test]
async fn a_user_supplied_with_the_wrong_tenant_is_refused_before_any_gate_runs() {
    let f = fixture(true);
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let wrong_tenant = common::test_user_in_tenant("u1", "alice", "t2");
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &wrong_tenant, &list, &session)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AuthnError::CrossTenant),
        "the store's tenant decides, before the tenant and lockout gates: {err:?}"
    );
    assert!(!session.is_authenticated().await);
    let rows_for_t2: Vec<_> = f
        .identity
        .events()
        .into_iter()
        .filter(|e| e.tenant_id == Some(axess_identity::testing::tenant("t2")))
        .collect();
    assert!(
        rows_for_t2.is_empty(),
        "no audit row may attribute the user to the supplied tenant: {rows_for_t2:?}"
    );
    let left = session.get_custom("axess.fido2.disc_started").await;
    assert!(
        left.as_ref().is_none_or(|v| v.is_null()),
        "the ceremony stamp is cleared on this refusal too: {left:?}"
    );
}

#[tokio::test]
async fn a_missing_ceremony_state_does_not_leave_its_timestamp_behind() {
    let f = fixture(true);
    let session = test_session();
    session
        .set_custom(
            "axess.fido2.disc_started",
            serde_json::Value::String(f.clock.now().to_rfc3339_numeric_offset()),
        )
        .await;
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &[], &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::NoFlow), "{err:?}");
    let left = session.get_custom("axess.fido2.disc_started").await;
    assert!(
        left.as_ref().is_none_or(|v| v.is_null()),
        "stamp left behind: {left:?}"
    );
}

// ── The cross-tenant refusals and the ceremony's tenant ─────────────────────

/// Counts the login failures the service reports.
#[derive(Default, Clone)]
struct FailureCount(std::sync::Arc<std::sync::atomic::AtomicU32>);

impl axess_core::metrics::AuthFlowMetrics for FailureCount {
    fn auth_failure(&self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A ceremony begun for one tenant refusing a user of another is a login
/// refusal like any other: it leaves a failed row naming the user and the
/// reason, and counts as a failure. It is not answered silently.
#[tokio::test]
async fn a_cross_tenant_refusal_is_audited_and_counted() {
    use axess_core::authn::event::{AuthEventStatus, AuthEventType};
    let f = fixture(true);
    let counter = FailureCount::default();
    let service = AuthnService::builder(f.identity.clone(), f.factors.clone())
        .with_clock(f.clock.clone())
        .with_fido2(AcceptingProvider(DefaultFido2Provider::new(
            WebauthnBuilder::new("localhost", &Url::parse("https://localhost:8443").unwrap())
                .unwrap()
                .build()
                .unwrap(),
        )))
        .with_clock(f.clock.clone())
        .with_metrics(
            axess_core::metrics::MetricSinks::noop()
                .with_auth_flow(std::sync::Arc::new(counter.clone())),
        )
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    service
        .begin_discoverable_login_in_tenant(&axess_identity::testing::tenant("t2"), &session)
        .await
        .unwrap();
    let list = stored(&f).await.unwrap_or_default();

    let err = service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();

    assert!(matches!(err, AuthnError::CrossTenant), "{err:?}");
    let rows: Vec<_> = f
        .identity
        .events()
        .into_iter()
        .filter(|e| {
            e.event_type == AuthEventType::FactorVerified
                && e.event_status == AuthEventStatus::Failure
                && e.error
                    .as_ref()
                    .is_some_and(|r| r.to_string() == "cross_tenant")
        })
        .collect();
    assert_eq!(rows.len(), 1, "one failed row names the refusal: {rows:?}");
    assert_eq!(rows[0].user_id, Some(uid("u1")));
    assert_eq!(
        rows[0].tenant_id,
        Some(test_user("u1", "alice").tenant_id),
        "attributed to the user's tenant of record"
    );
    assert_eq!(rows[0].session_key, Some(session.session_key().await));
    assert_eq!(
        counter.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "and counted as a login failure"
    );
}

/// A user whose supplied record carries the wrong tenant is refused with a
/// row attributed to the tenant of record, never to the supplied one.
#[tokio::test]
async fn a_wrong_tenant_on_the_record_is_audited_against_the_tenant_of_record() {
    use axess_core::authn::event::{AuthEventStatus, AuthEventType};
    let f = fixture(true);
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let wrong_tenant = common::test_user_in_tenant("u1", "alice", "t2");
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &wrong_tenant, &list, &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::CrossTenant), "{err:?}");
    let rows: Vec<_> = f
        .identity
        .events()
        .into_iter()
        .filter(|e| {
            e.event_type == AuthEventType::FactorVerified
                && e.event_status == AuthEventStatus::Failure
                && e.error
                    .as_ref()
                    .is_some_and(|r| r.to_string() == "cross_tenant")
        })
        .collect();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].user_id, Some(uid("u1")));
    assert_eq!(rows[0].tenant_id, Some(test_user("u1", "alice").tenant_id));
}

/// The tenant a ceremony began for is retired with the ceremony on every
/// way out, so it cannot bind a later ceremony begun without one. The
/// tenant-gate exit (a suspended tenant) is one of those ways out.
#[tokio::test]
async fn the_ceremony_tenant_is_cleared_on_the_tenant_gate_exit() {
    use axess_core::authn::types::{EntityState, StatusDetail};
    let f = fixture_with(
        true,
        vec![vec![FactorKind::Fido2]],
        EntityState::Suspended(StatusDetail::administrative("hold", start())),
    );
    let session = test_session();
    f.service
        .begin_discoverable_login_in_tenant(&test_user("u1", "alice").tenant_id, &session)
        .await
        .unwrap();
    let list = stored(&f).await.unwrap_or_default();
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::InvalidAssertion), "{err:?}");
    let left = session.get_custom("axess.fido2.disc_tenant").await;
    assert!(
        left.as_ref().is_none_or(|v| v.is_null()),
        "the ceremony tenant is cleared with the ceremony: {left:?}"
    );
}

/// The same on the expiry exit.
#[tokio::test]
async fn the_ceremony_tenant_is_cleared_on_the_expiry_exit() {
    let f = fixture(true);
    let session = test_session();
    f.service
        .begin_discoverable_login_in_tenant(&test_user("u1", "alice").tenant_id, &session)
        .await
        .unwrap();
    let list = stored(&f).await.unwrap_or_default();
    f.clock.advance(axess_clock::SignedDuration::hours(1));
    let err = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::NoFlow), "{err:?}");
    let left = session.get_custom("axess.fido2.disc_tenant").await;
    assert!(
        left.as_ref().is_none_or(|v| v.is_null()),
        "the ceremony tenant is cleared with the ceremony: {left:?}"
    );
}

/// A store error at one of the gates before the assertion is verified ends
/// the call, and the ceremony it began is gone from the session whichever way
/// it ended: a retry starts a new ceremony, it does not finish the old one.
#[tokio::test]
async fn a_store_error_at_a_gate_clears_the_discoverable_ceremony() {
    let f = fixture(true);
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    assert!(
        session.get_custom("axess.fido2.disc_state").await.is_some(),
        "the ceremony is under way"
    );
    f.identity.arm_account_status_failure();

    let result = f
        .service
        .finish_discoverable_login(&assertion(), &alice(), &list, &session)
        .await;

    assert!(matches!(result, Err(AuthnError::Store(_))), "{result:?}");
    assert!(
        session
            .get_custom("axess.fido2.disc_state")
            .await
            .is_none_or(|v| v.is_null()),
        "the ceremony state outlived a failed call"
    );
}

// ── The assertion names its user ─────────────────────────────────────────────

/// What a passwordless finish answers for `assertion` presented as `user`,
/// with the stored passkey and a provider that accepts any signature: only
/// the user handle stands between the assertion and a login.
async fn finish_as(
    assertion: &PublicKeyCredential,
    user: &axess_core::authn::types::User,
) -> (
    Fixture,
    axess_core::session::extractor::AuthSession,
    Result<FactorOutcome, String>,
) {
    let f = fixture(true);
    let session = test_session();
    let list = begin_discoverable(&f, &session).await;
    let outcome = f
        .service
        .finish_discoverable_login(assertion, user, &list, &session)
        .await
        .map_err(|e| format!("{e:?}"));
    (f, session, outcome)
}

/// A refused handle is a failed assertion: counted, the ceremony consumed,
/// nobody signed in.
async fn assert_refused_as_a_failed_assertion(
    f: &Fixture,
    session: &axess_core::session::extractor::AuthSession,
    outcome: Result<FactorOutcome, String>,
    case: &str,
) {
    assert_eq!(
        outcome.as_ref().err().map(String::as_str),
        Some("InvalidAssertion"),
        "{case}: {outcome:?}"
    );
    assert!(!session.is_authenticated().await, "{case}");
    assert_eq!(f.identity.failed_attempts_for("u1"), 1, "{case}");
    assert!(
        session
            .get_custom("axess.fido2.disc_state")
            .await
            .is_none_or(|v| v.is_null()),
        "{case}: the challenge was consumed"
    );
}

#[tokio::test]
async fn an_assertion_whose_user_handle_names_another_account_is_refused() {
    let (f, session, outcome) = finish_as(&assertion_naming(Some(BOB_HANDLE_B64)), &alice()).await;
    assert_refused_as_a_failed_assertion(&f, &session, outcome, "another account's handle").await;
}

#[tokio::test]
async fn an_assertion_with_no_user_handle_is_refused() {
    let (f, session, outcome) = finish_as(&assertion_naming(None), &alice()).await;
    assert_refused_as_a_failed_assertion(&f, &session, outcome, "no handle").await;
}

/// A user whose record holds no WebAuthn handle cannot be named by one: the
/// application did not keep the handle its registration minted.
#[tokio::test]
async fn a_user_with_no_handle_on_record_is_refused() {
    let (f, session, outcome) = finish_as(&assertion(), &test_user("u1", "alice")).await;
    assert_refused_as_a_failed_assertion(&f, &session, outcome, "no handle on record").await;
}

#[tokio::test]
async fn an_assertion_naming_its_user_signs_in() {
    let (_, session, outcome) = finish_as(&assertion(), &alice()).await;
    assert!(
        matches!(outcome, Ok(FactorOutcome::Authenticated)),
        "{outcome:?}"
    );
    assert!(session.is_authenticated().await);
}

/// The start of a ceremony is stored in the session as RFC 3339 text with a
/// numeric UTC offset, the form earlier releases wrote and read.
#[tokio::test]
async fn a_ceremony_start_is_stored_as_rfc_3339_with_a_numeric_offset() {
    let f = fixture(true);
    let session = test_session();
    f.service.begin_discoverable_login(&session).await.unwrap();
    let stored = session.get_custom("axess.fido2.disc_started").await;
    assert_eq!(stored, Some(serde_json::json!("2026-01-01T00:00:00+00:00")));
}
