//! What each e-mail verification policy admits on a first login: under
//! `Required` only an address the provider says it verified creates a user,
//! and a missing `email_verified` counts as unverified; under `NotRequired`
//! every address does.

use axess::SystemRng;
use axess::authn::{EntityState, Tenant, TenantId, UserId};
use axess::federation::oauth::OAuthClaims;
use axess::testing::{MockClock, MockIdentityStore};
use axess_example_oauth::identities::MemoryFederatedIdentities;
use axess_example_oauth::provisioning::{
    EmailVerification, Provisioner, Provisioning, Resolution, ResolveError, TenantPolicy,
};
use std::sync::Arc;

/// A first login whose provider says `email_verified` is `verified`.
fn claims(verified: Option<bool>) -> OAuthClaims {
    OAuthClaims {
        provider: "idp".into(),
        subject: "s-1".to_string(),
        email: Some("sam@example.com".to_string()),
        email_verified: verified,
        name: Some("Sam".to_string()),
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: None,
        nonce: None,
        id_token_hint: None,
        additional_claims: serde_json::json!({"iss": "https://idp.example"}),
        dpop_key: None,
    }
}

/// A provisioner that creates users just in time, in an empty tenant, under
/// `email_verification`.
fn provisioner(
    email_verification: EmailVerification,
) -> Provisioner<MockIdentityStore, MemoryFederatedIdentities> {
    let clock = MockClock::at_reference();
    let tenant = TenantId::new(&SystemRng);
    let identity = MockIdentityStore::new()
        .with_clock(Arc::new(clock.clone()))
        .with_tenant(
            Tenant::new(
                tenant.to_string(),
                "acme",
                "Acme",
                EntityState::Active,
                UserId::system(),
                MockClock::reference_time(),
            )
            .expect("tenant"),
        );
    Provisioner::new(
        identity,
        Arc::new(MemoryFederatedIdentities::new()),
        TenantPolicy {
            tenant,
            provisioning: Provisioning::JustInTime,
            email_verification,
        },
        Arc::new(clock),
        Arc::new(SystemRng),
    )
}

#[tokio::test]
async fn required_admits_a_verified_address() {
    let resolved = provisioner(EmailVerification::Required)
        .resolve(&claims(Some(true)))
        .await;

    assert!(
        matches!(resolved, Ok(Resolution::Created(_))),
        "{resolved:?}"
    );
}

#[tokio::test]
async fn required_refuses_an_unverified_address() {
    let resolved = provisioner(EmailVerification::Required)
        .resolve(&claims(Some(false)))
        .await;

    assert!(
        matches!(resolved, Err(ResolveError::UnverifiedEmail)),
        "{resolved:?}"
    );
}

#[tokio::test]
async fn required_refuses_an_address_with_no_verification_claim() {
    let resolved = provisioner(EmailVerification::Required)
        .resolve(&claims(None))
        .await;

    assert!(
        matches!(resolved, Err(ResolveError::UnverifiedEmail)),
        "{resolved:?}"
    );
}

#[tokio::test]
async fn not_required_admits_any_address() {
    for verified in [Some(true), Some(false), None] {
        let resolved = provisioner(EmailVerification::NotRequired)
            .resolve(&claims(verified))
            .await;

        assert!(
            matches!(resolved, Ok(Resolution::Created(_))),
            "email_verified {verified:?}: {resolved:?}"
        );
    }
}
