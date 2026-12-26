//! The record of the tenant provider a session logged in through, in a
//! session whose custom data has no room for it.

use super::super::state::CeremonyTenant;
use super::claim_lock::leave_finished;
use crate::authn::assurance::FactorAssurance;
use crate::authn::factor::FactorKind;
use crate::authn::service::AuthnService;
use crate::session::data::{AuthFlow, AuthState, CustomLimits, json_byte_len};
use crate::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    tenant_record_at, test_session, user_record_at,
};
use axess_clock::testing::MockClock;
use axess_factors::oauth::{OAuthClaims, types::keys};

fn claims() -> OAuthClaims {
    OAuthClaims {
        provider: "sso".into(),
        subject: "external-sub".into(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: None,
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

/// Data under a key the application keeps across a login may leave no room
/// for the record. A login without it would read as one of the global
/// registration, whose provider of the same name is another server.
#[tokio::test]
async fn a_login_records_its_tenant_provider_whatever_the_application_keeps() {
    let user = user_record_at("u1", "t1", MockClock::reference_time());
    let svc = AuthnService::builder(
        MockIdentityStore::new()
            .with_tenant(tenant_record_at("t1", MockClock::reference_time()))
            .with_user(user.clone()),
        MockFactorStore::new(),
    )
    .with_clock(MockClock::at_reference())
    .with_preserved_custom_keys(["cart"])
    .build();
    let claims = claims();
    let session = test_session();
    let bound = CeremonyTenant {
        tenant: user.tenant_id,
        provider_from_tenant: true,
    };
    leave_finished(&svc, &session, "sso", &claims.subject, None, Some(bound)).await;
    assert!(session.set_custom("cart", "x".repeat(200).into()).await);
    {
        let mut inner = session.handle().0.write().await;
        let cart = serde_json::json!({ "cart": "x".repeat(200) });
        inner.custom_limits = CustomLimits::cap(json_byte_len(&cart));
    }

    svc.with_audit_context(crate::authn::RequestAudit::for_test(
        crate::authn::event::AuditContext::default(),
    ))
    .complete_oauth_login(&user, &claims, &session)
    .await
    .expect("login");

    assert_eq!(
        session.get_custom(keys::LOGIN_TENANT).await,
        Some(serde_json::json!({ "provider": "sso", "tenant": user.tenant_id.to_string() }))
    );
}

/// A step-up proves presence again in the session the login made: the
/// tokens of that login are still the tenant provider's. A login of someone
/// else on the session begins without the record.
#[tokio::test]
async fn a_step_up_keeps_the_login_tenant_and_a_new_login_drops_it() {
    let at = MockClock::reference_time();
    let user = user_record_at("u1", "t1", at);
    for (flow, kept) in [
        (AuthFlow::StepUp { signed_in_at: at }, true),
        (AuthFlow::Login, false),
    ] {
        let session = test_session();
        let record = serde_json::json!({ "provider": "sso", "tenant": user.tenant_id.to_string() });
        session.set_login_tenant(record.clone()).await;
        let step = vec![FactorKind::Password.into()];
        session
            .begin_authenticating(user.id, user.tenant_id, "m".into(), step)
            .await;
        if let AuthState::Authenticating { flow: open, .. } =
            &mut session.handle().0.write().await.data.auth_state
        {
            *open = flow;
        }
        session
            .advance_factor(FactorAssurance::for_kind(FactorKind::Password, at), &[])
            .await;
        assert!(session.is_authenticated().await);
        assert_eq!(
            session.get_custom(keys::LOGIN_TENANT).await,
            kept.then_some(record),
            "{flow:?}"
        );
    }
}

/// The record is the login's own, also in an application that names its key
/// among those kept across a login: the record of an earlier login on the
/// session would send this login's tokens to another tenant's provider.
#[tokio::test]
async fn a_login_never_keeps_the_record_of_an_earlier_one() {
    let user = user_record_at("u1", "t1", MockClock::reference_time());
    let svc = AuthnService::builder(
        MockIdentityStore::new()
            .with_tenant(tenant_record_at("t1", MockClock::reference_time()))
            .with_user(user.clone()),
        MockFactorStore::new(),
    )
    .with_clock(MockClock::at_reference())
    .with_preserved_custom_keys([keys::LOGIN_TENANT])
    .build();
    let earlier = serde_json::json!({ "provider": "sso", "tenant": "another" });
    let own = serde_json::json!({ "provider": "sso", "tenant": user.tenant_id.to_string() });
    let tenants_provider = CeremonyTenant {
        tenant: user.tenant_id,
        provider_from_tenant: true,
    };
    for (bound, recorded) in [(Some(tenants_provider), Some(own)), (None, None)] {
        let session = test_session();
        let claims = claims();
        session.set_login_tenant(earlier.clone()).await;
        leave_finished(&svc, &session, "sso", &claims.subject, None, bound).await;
        svc.with_audit_context(crate::authn::RequestAudit::for_test(
            crate::authn::event::AuditContext::default(),
        ))
        .complete_oauth_login(&user, &claims, &session)
        .await
        .expect("login");
        assert_eq!(session.get_custom(keys::LOGIN_TENANT).await, recorded);
    }
}
