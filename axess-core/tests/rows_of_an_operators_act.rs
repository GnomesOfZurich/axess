//! The audit rows of an operator's act on a client's ownership when the audit
//! store is slow to answer, or answers that it is down: an attestation nobody
//! was given does not stand on the trail alone, and a refusal or a hand-over
//! that is done is answered though its row is not.

#![cfg(all(feature = "testing", feature = "oauth"))]

use std::sync::Arc;
use std::time::Duration;

use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::ids::TenantId;
use axess_core::authn::service::{
    AuthnService, CLIENT_OWNERSHIP_ATTESTED_REASON, ProviderChangeError, RequestAuthnService,
};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::oauth_tenant::{
    ClientOwnershipProof, MemoryTenantOAuthProviderStore, OwnershipClaim, OwnershipFuture,
    OwnershipProofs, OwnershipPurpose, StoredTenantOAuthProviders, TenantClientCredential,
    TenantDpop, TenantOAuthProviderRecord,
};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_tenant::OwnershipAssumed;
use axess_factors::FactorSecret;

const ISSUER: &str = "https://idp.example";

fn record() -> TenantOAuthProviderRecord {
    TenantOAuthProviderRecord {
        tenant_id: common::tid("acme"),
        name: "sso".into(),
        issuer: ISSUER.to_owned(),
        client_id: "public-app".to_owned(),
        redirect_url: "https://rp.example/callback".into(),
        scopes: vec![],
        credential: TenantClientCredential::Secret(FactorSecret::Plain(String::new().into())),
        dpop: TenantDpop::Advertised,
        kind: None,
        id_tokens: Default::default(),
        dpop_algorithm: None,
        revision: 0,
    }
}

/// A service that waits 20 ms for a row, over an identity store that knows a
/// deployment's operator and an administrator of another tenant.
fn service(
    clock: &MockClock,
) -> (
    RequestAuthnService<MockIdentityStore, MockFactorStore>,
    MockIdentityStore,
) {
    let mut operator = common::test_user_in_tenant("operator-1", "operator", "unused");
    operator.tenant_id = TenantId::SYSTEM;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(common::test_tenant())
        .with_user(operator)
        .with_user(common::test_user_in_tenant("beta-admin", "admin", "beta"));
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_provider_validation_timeout(Duration::from_millis(20))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (service, identity)
}

/// The answer of `act`, which must not wait for the audit store for ever.
async fn answered<T>(act: impl Future<Output = T>) -> T {
    let answer = tokio::time::timeout(Duration::from_secs(10), act).await;
    answer.expect("the act is answered")
}

/// The store may have kept the row of an attestation it did not answer for,
/// or answered an error for, so a failure row that names the same follows it.
#[tokio::test]
async fn an_attestation_whose_row_is_not_confirmed_leaves_a_failure_row() {
    let clock = common::test_clock();
    for errs in [true, false] {
        let (service, identity) = service(&clock);
        let gate = identity.hold_next_record_event_then_fail();
        if errs {
            gate.add_permits(1);
        }

        let (operator, record) = (common::uid("operator-1"), record());
        let act =
            service.attest_tenant_oauth_client_as(&operator, &record, OwnershipPurpose::Register);
        let refused = answered(act).await.expect_err("no row, no attestation");

        assert!(
            matches!(refused, ProviderChangeError::Audit { .. }),
            "{refused}"
        );
        let rows = identity.events();
        assert_eq!(rows.len(), 1, "errs: {errs}: {rows:?}");
        assert_eq!(rows[0].event_type, AuthEventType::MethodEnabled);
        assert_eq!(rows[0].event_status, AuthEventStatus::Failure);
        assert_eq!(rows[0].actor_id, Some(operator));
        assert_eq!(rows[0].tenant_id, Some(record.tenant_id));
        let reason = rows[0].error.as_ref().unwrap().to_string();
        assert!(
            reason.starts_with(CLIENT_OWNERSHIP_ATTESTED_REASON),
            "{reason}"
        );
        assert!(reason.contains(ISSUER), "{reason}");
        assert!(reason.ends_with(&refused.to_string()), "{reason}");
    }
}

/// The refusal of one who is no operator is answered though the store never
/// takes its row.
#[tokio::test]
async fn a_refused_act_behind_an_audit_store_that_hangs_is_answered() {
    let (service, identity) = service(&common::test_clock());
    identity.arm_record_event_hang();

    let (actor, record) = (common::uid("beta-admin"), record());
    let act = service.attest_tenant_oauth_client_as(&actor, &record, OwnershipPurpose::Register);
    let refused = answered(act).await.expect_err("no operator");

    assert!(
        matches!(refused, ProviderChangeError::NotADeploymentOperator),
        "{refused}"
    );
}

/// Accepts every claim, and has the audit store hang from then on.
struct ProvenAsTheAuditStoreHangs(MockIdentityStore);

impl ClientOwnershipProof for ProvenAsTheAuditStoreHangs {
    fn prove<'a>(&'a self, claim: &'a OwnershipClaim<'a>) -> OwnershipFuture<'a> {
        self.0.arm_record_event_hang();
        OwnershipAssumed.prove(claim)
    }
}

/// A hand-over that is done is answered though the store never takes the rows
/// that say so: the row of its request stands.
#[tokio::test]
async fn a_hand_over_whose_last_rows_are_never_answered_for_is_answered() {
    let clock = common::test_clock();
    let (service, identity) = service(&clock);
    let directory = StoredTenantOAuthProviders::new_unencrypted(
        Arc::new(MemoryTenantOAuthProviderStore::new()),
        OwnershipProofs::accept(ProvenAsTheAuditStoreHangs(identity.clone())),
    )
    .with_clock(Arc::new(clock));

    let operator = common::uid("operator-1");
    let act = service.reassign_tenant_oauth_pair_as(&operator, &directory, record(), None);
    answered(act).await.expect("the hand-over is done");

    assert_eq!(identity.events().len(), 1, "the row of the request");
    assert_eq!(
        directory.holder_of(ISSUER, "public-app").await.unwrap(),
        Some((common::tid("acme"), "sso".to_owned()))
    );
}
