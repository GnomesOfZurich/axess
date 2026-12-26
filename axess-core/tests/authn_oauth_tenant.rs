#![cfg(all(feature = "testing", feature = "oauth"))]
//! OAuth completion is bound to the begin-side expected tenant, and the
//! identity-cross-checked `SessionValidator` catches mid-flight tenant
//! tampering.

use axess_clock::testing::Shift;
use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::{error::AuthnError, service::AuthnService, types::Tenant};
use axess_core::testing::AuthSessionTestExt;
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use axess_factors::oauth::OAuthClaims;
use common::{start, test_tenant, test_user_in_tenant, tid};

fn fake_claims() -> OAuthClaims {
    OAuthClaims {
        provider: "test".into(),
        subject: "external-sub-123".into(),
        email: Some("alice@example.com".into()),
        email_verified: Some(true),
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

fn empty_claims(subject: &str) -> OAuthClaims {
    OAuthClaims {
        provider: "test".into(),
        subject: subject.into(),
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

/// A login of `claims` through a provider of no built-in kind, whose callback
/// arrived at the start of the test's world.
fn finished(claims: &OAuthClaims, begun_for: BegunFor) -> FinishedLogin<'_> {
    FinishedLogin {
        claims,
        at: start(),
        issuer: None,
        kind: axess_core::authn::FederatedProvider::Custom(claims.provider.to_string()),
        begun_for,
    }
}

// ── The tenant a login was begun for ────────────────────────────────────────

/// The resolver returned a user of `t2` for a login begun for `t1`. Both
/// tenants exist and are active, so the login's own tenant alone refuses the
/// user: a login would otherwise go to whichever tenant holds the same
/// address.
#[tokio::test]
async fn complete_oauth_login_refuses_cross_tenant_when_expected_tenant_set() {
    let clock = common::test_clock();
    let user = test_user_in_tenant("u1", "alice", "t2");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_tenant(Tenant {
            id: tid("t2"),
            identifier: "other".into(),
            ..test_tenant()
        })
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    for (begun_for, signs_in) in [("t1", false), ("t2", true)] {
        let session = test_session();
        let begun_for = BegunFor::Tenant(tid(begun_for));
        leave_finished_login(&session, finished(&fake_claims(), begun_for)).await;
        let res = svc
            .complete_oauth_login(&user, &fake_claims(), &session)
            .await;
        if signs_in {
            res.expect("a login of the user's own tenant");
        } else {
            assert!(matches!(res, Err(AuthnError::CrossTenant)), "{res:?}");
        }
        assert_eq!(session.is_authenticated().await, signs_in);
    }
}

/// The tenant's status gates an OAuth completion as it gates a password or
/// passkey login: a user of a suspended tenant is refused before the session
/// flips, whatever the IdP said.
#[tokio::test]
async fn complete_oauth_login_refuses_a_suspended_tenant() {
    let clock = common::test_clock();
    use axess_core::authn::types::{EntityState, StatusDetail};
    let user = test_user_in_tenant("u1", "alice", "t1");
    let mut tenant = test_tenant();
    tenant.status = EntityState::Suspended(StatusDetail::administrative("hold", start()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(tenant)
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    leave_finished_login(&session, finished(&fake_claims(), BegunFor::NoTenant)).await;

    let err = svc
        .complete_oauth_login(&user, &fake_claims(), &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::CrossTenant), "{err:?}");
    assert!(
        !session.is_authenticated().await,
        "a suspended tenant's user must not be authenticated by an IdP"
    );
}

/// With no session registry configured, a suspended user is still refused:
/// the account-status gate does not depend on the registry being present.
#[tokio::test]
async fn complete_oauth_login_refuses_a_suspended_user_without_a_registry() {
    let clock = common::test_clock();
    use axess_core::authn::types::{EntityState, StatusDetail};
    let mut user = test_user_in_tenant("u1", "alice", "t1");
    user.status = EntityState::Suspended(StatusDetail::administrative("hold", start()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    leave_finished_login(
        &session,
        finished(&fake_claims(), BegunFor::Tenant(tid("t1"))),
    )
    .await;

    let err = svc
        .complete_oauth_login(&user, &fake_claims(), &session)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthnError::Locked { until: None }), "{err:?}");
    assert!(
        !session.is_authenticated().await,
        "a suspended user must not be authenticated by an IdP when no registry is configured"
    );
}

/// Every status that does not allow login is refused with its own answer: a
/// suspension as `Locked`, any other state as `NotActive` carrying the
/// state. `Locked` carries the end of a suspension by the rule of the factor
/// steps: only for a lockout a store keeps as a state, so the answer does
/// not say that an operator holds the account or until when.
#[tokio::test]
async fn complete_oauth_login_answers_each_non_active_status_with_its_own_variant() {
    let clock = common::test_clock();
    use axess_core::authn::types::{EntityState, StatusDetail};
    let detail = |until| StatusDetail::administrative("hold", start()).with_until(until);
    let ends = start().plus(axess_clock::SignedDuration::hours(1));
    let began = ends.minus(axess_clock::SignedDuration::hours(2));
    let ending = |detail: StatusDetail| {
        EntityState::Suspended(detail.with_until(Some(axess_clock::Until::At(ends))))
    };
    let cases = [
        (EntityState::Suspended(detail(None)), None),
        (
            EntityState::Suspended(detail(Some(axess_clock::Until::At(ends)))),
            None,
        ),
        (
            ending(StatusDetail::lockout("too many attempts", began)),
            Some(Some(ends)),
        ),
        (ending(StatusDetail::verification("pending", began)), None),
        (ending(StatusDetail::closure("closing", began)), None),
        (EntityState::Guest, None),
        (EntityState::Candidate, None),
        (EntityState::Pending(detail(None)), None),
        (EntityState::Terminated(detail(None)), None),
        (EntityState::Archived(detail(None)), None),
    ];
    for (status, locked_until) in cases {
        let mut user = test_user_in_tenant("u1", "alice", "t1");
        user.status = status.clone();
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(user.clone());
        let svc = AuthnService::builder(identity, MockFactorStore::new())
            .with_clock(clock.clone())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let session = test_session();
        leave_finished_login(
            &session,
            finished(&fake_claims(), BegunFor::Tenant(tid("t1"))),
        )
        .await;

        let err = svc
            .complete_oauth_login(&user, &fake_claims(), &session)
            .await
            .unwrap_err();

        match (locked_until, &err) {
            (Some(until), AuthnError::Locked { until: got }) => {
                assert_eq!(*got, until.map(axess_clock::Until::At))
            }
            (None, AuthnError::Locked { until: None })
                if matches!(status, EntityState::Suspended(_)) => {}
            (None, AuthnError::NotActive(got)) if !matches!(status, EntityState::Suspended(_)) => {
                assert_eq!(*got, status)
            }
            _ => panic!("{status:?} answered {err:?}"),
        }
        assert!(!session.is_authenticated().await, "{status:?}");
    }
}

#[tokio::test]
async fn complete_oauth_login_accepts_when_tenant_matches() {
    let clock = common::test_clock();
    let user = test_user_in_tenant("u1", "alice", "t1");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();

    leave_finished_login(
        &session,
        finished(&fake_claims(), BegunFor::Tenant(tid("t1"))),
    )
    .await;

    svc.complete_oauth_login(&user, &fake_claims(), &session)
        .await
        .expect("matching tenant should authenticate");
    assert!(session.is_authenticated().await);
}

#[tokio::test]
async fn complete_oauth_login_unbound_session_unaffected() {
    let clock = common::test_clock();
    // A login begun for no tenant (`begin_oauth_login`) meets no tenant
    // rail. The
    // user's own tenant must still exist and admit logins, as for every
    // other login path, so the store holds it.
    let user = test_user_in_tenant("u1", "alice", "t2");
    let mut other = test_tenant();
    other.id = tid("t2");
    other.identifier = "other".into();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_tenant(other)
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    leave_finished_login(&session, finished(&fake_claims(), BegunFor::NoTenant)).await;
    svc.complete_oauth_login(&user, &fake_claims(), &session)
        .await
        .expect("a login of no tenant signs the user in");
    assert!(session.is_authenticated().await);
}

/// What the callback leaves of a login says whom it was begun for. One that
/// does not is refused, never taken for a login of no tenant: a record that
/// leaves the tenant out, and the bare lock of an earlier release, also with
/// the tenant beside it under the key that release used.
#[tokio::test]
async fn a_finished_login_that_does_not_state_its_tenant_is_refused() {
    use axess_factors::oauth::keys;

    let clock = common::test_clock();
    let user = test_user_in_tenant("u1", "alice", "t1");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    for (member, beside, admitted) in [
        (None, false, true),
        (Some("tenant"), false, false),
        (Some("tenant"), true, false),
        (Some("lock"), false, false),
        (Some("lock"), true, false),
    ] {
        let session = test_session();
        leave_finished_login(&session, finished(&fake_claims(), BegunFor::NoTenant)).await;
        let mut left = session.get_custom(keys::CLAIM_LOCK).await.unwrap();
        match member {
            Some("lock") => left = left["lock"].take(),
            Some(member) => {
                left.as_object_mut().unwrap().remove(member).expect("there");
            }
            None => {}
        }
        assert!(session.set_custom(keys::CLAIM_LOCK, left).await);
        if beside {
            let tenant = tid("t1").to_string();
            assert!(
                session
                    .set_custom(keys::CEREMONY_TENANT, tenant.into())
                    .await
            );
        }

        let done = svc
            .complete_oauth_login(&user, &fake_claims(), &session)
            .await;

        let what = format!("without {member:?}, tenant beside: {beside}: {done:?}");
        assert_eq!(done.is_ok(), admitted, "{what}");
        assert_eq!(session.is_authenticated().await, admitted, "{what}");
        if !admitted {
            assert!(matches!(done, Err(AuthnError::NoFlow)), "{what}");
        }
    }
}

// ── SessionValidator with identity cross-check ──────────────────────────────

#[tokio::test]
async fn validator_with_identity_check_invalidates_tenant_mismatch() {
    let clock = common::test_clock();
    let user = test_user_in_tenant("u1", "alice", "t1");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));

    let session = test_session();
    leave_finished_login(
        &session,
        finished(&empty_claims("external-sub"), BegunFor::NoTenant),
    )
    .await;
    svc.complete_oauth_login(&user, &empty_claims("external-sub"), &session)
        .await
        .unwrap();

    // Plain validator: passes (registry not configured, no tenant rail).
    let plain = svc.session_validator();
    assert!(plain.is_valid(&session).await.unwrap());

    // Tamper the session: rewrite tenant_id to t2 (simulating store tampering).
    tamper_session_tenant_to(&session, "t2").await;

    // Plain validator can't catch it.
    assert!(plain.is_valid(&session).await.unwrap());

    // Validator with identity check catches the mismatch.
    let strict = svc.session_validator_with_identity_check();
    assert!(
        !strict.is_valid(&session).await.unwrap(),
        "tenant tampering must be caught by identity-cross-checked validator"
    );
}

#[tokio::test]
async fn validator_with_identity_check_passes_unmodified_session() {
    let clock = common::test_clock();
    let user = test_user_in_tenant("u1", "alice", "t1");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(user.clone());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    leave_finished_login(
        &session,
        finished(&empty_claims("external-sub"), BegunFor::NoTenant),
    )
    .await;
    svc.complete_oauth_login(&user, &empty_claims("external-sub"), &session)
        .await
        .unwrap();
    let strict = svc.session_validator_with_identity_check();
    assert!(strict.is_valid(&session).await.unwrap());
}

/// Mutate the session's stated tenant_id directly. Simulates an attacker who
/// has rewritten the session-store row without going through the library's
/// state-transition methods. The simplest in-test approximation: re-issue
/// set_authenticated with the wrong tenant, which the library happily does
/// if the caller asks (no rail there).
async fn tamper_session_tenant_to(
    session: &axess_core::session::extractor::AuthSession,
    tenant: &str,
) {
    let user_id = session.user_id().await.unwrap();
    session
        .set_authenticated(user_id, tid(tenant), start())
        .await;
}

/// What the callback left says of the provider goes into the session: its
/// kind, and the tenant whose own provider it is.
#[tokio::test]
async fn a_finished_login_states_the_kind_and_the_tenant_of_its_provider() {
    let clock = common::test_clock();
    use axess_core::authn::factor::{FactorKind, FederatedProvider};
    use axess_factors::oauth::keys;

    let user = test_user_in_tenant("u1", "alice", "t1");
    let svc = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(user.clone()),
        MockFactorStore::new(),
    )
    .with_clock(clock)
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let own = serde_json::json!({ "provider": "test", "tenant": tid("t1").to_string() });
    for (begun_for, recorded) in [
        (BegunFor::Tenant(tid("t1")), None),
        (BegunFor::TenantProvider(tid("t1")), Some(own)),
    ] {
        let session = test_session();
        let claims = fake_claims();
        let login = FinishedLogin {
            kind: FederatedProvider::Google,
            ..finished(&claims, begun_for)
        };
        leave_finished_login(&session, login).await;
        svc.complete_oauth_login(&user, &claims, &session)
            .await
            .expect("login");

        let proved = session.assurance().await;
        assert_eq!(
            proved[0].kind,
            FactorKind::Federated(FederatedProvider::Google)
        );
        assert_eq!(session.get_custom(keys::LOGIN_TENANT).await, recorded);
    }
}
