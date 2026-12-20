#![cfg(feature = "testing")]
//! A deployment that changed its Argon2 cost more than once names every
//! earlier cost, and every refusal on the password form spends one run at
//! the current cost and one at each named earlier cost, whatever the stored
//! hash was made under: an unknown identifier and a wrong password against a
//! hash of any named generation are the same work, and a right password
//! against an earlier generation still signs in.

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::factor::{FactorConfig, PasswordConfig, PasswordRules, ZeroizedString};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::types::LockoutPolicy;
use axess_core::blocking::KdfExecutor;
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use axess_factors::Argon2Cost;
use axess_factors::password::recording::{self, Parameters};
use common::{password_method, test_tenant, test_user, uid, user_scope};
use std::sync::Arc;

const PASSWORD: &str = "Sample2+";

/// Memory of `mib` MiB, two passes, one lane.
fn cost(mib: u32) -> Argon2Cost {
    Argon2Cost::new(mib * 1024, 2, 1).expect("a cost above the floor")
}

fn params(cost: Argon2Cost) -> Parameters {
    (cost.m_cost_kib(), cost.t_cost(), cost.p_cost())
}

/// The current cost of the service under test.
fn current() -> Argon2Cost {
    cost(22)
}

/// Every earlier cost the deployment hashed under, oldest first.
fn earlier() -> Vec<Argon2Cost> {
    vec![Argon2Cost::default(), cost(20), cost(21)]
}

/// A service at [`current`] naming every [`earlier`] cost, holding `alice`
/// with a hash of [`PASSWORD`] made at `stored`.
fn service(
    clock: &MockClock,
    stored: Argon2Cost,
) -> (
    RequestAuthnService<MockIdentityStore, MockFactorStore>,
    Arc<KdfExecutor>,
) {
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        .with_lockout_policy(
            LockoutPolicy {
                max_attempts: 100,
                ..LockoutPolicy::default()
            }
            .without_throttle(),
        );
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            FactorConfig::Password(PasswordConfig {
                hash: ZeroizedString::new(axess_factors::hash_password_with_salt_and_cost(
                    PASSWORD, &[7u8; 16], stored,
                )),
                rules: PasswordRules::default(),
                password_id: None,
            }),
        )
        .with_method(&uid("u1"), password_method());
    let kdf = Arc::new(KdfExecutor::inline());
    let svc = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_kdf_executor(kdf.clone())
        .with_argon2_cost(current())
        .with_previous_argon2_costs(earlier())
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (svc, kdf)
}

/// The answer, the Argon2 runs (sorted) and the executor jobs of one
/// `login_with_password`. The dummy hashes are made before measuring.
async fn measured(
    svc: &RequestAuthnService<MockIdentityStore, MockFactorStore>,
    kdf: &KdfExecutor,
    identifier: &str,
    password: &str,
) -> (FactorOutcome, Vec<Parameters>, u64) {
    svc.burn_password_check("warm").await.unwrap();
    let recording = recording::start();
    let jobs = kdf.jobs_started();
    let outcome = svc
        .login_with_password(identifier, "default", password, &test_session())
        .await
        .unwrap();
    let mut runs = recording.take();
    runs.sort_unstable();
    (outcome, runs, kdf.jobs_started() - jobs)
}

/// One run at the current cost and one at each earlier cost, one job each.
fn every_generation() -> (Vec<Parameters>, u64) {
    let mut runs: Vec<Parameters> = earlier().into_iter().map(params).collect();
    runs.push(params(current()));
    runs.sort_unstable();
    let jobs = runs.len() as u64;
    (runs, jobs)
}

#[tokio::test]
async fn every_refusal_spends_one_run_at_each_named_generation() {
    let clock = common::test_clock();
    let (svc, kdf) = service(&clock, current());
    let (outcome, runs, jobs) = measured(&svc, &kdf, "nobody", "wrong").await;
    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "{outcome:?}"
    );
    assert_eq!((runs, jobs), every_generation(), "an unknown identifier");

    let mut generations = earlier();
    generations.push(current());
    for stored in generations {
        let (svc, kdf) = service(&clock, stored);
        let (outcome, runs, jobs) = measured(&svc, &kdf, "alice", "wrong").await;
        assert!(
            matches!(outcome, FactorOutcome::InvalidCredential),
            "{stored:?}: {outcome:?}"
        );
        assert_eq!(
            (runs, jobs),
            every_generation(),
            "a wrong password against a hash at {stored:?}"
        );
    }
}

#[tokio::test]
async fn a_right_password_under_any_named_generation_signs_in() {
    let clock = common::test_clock();
    for stored in earlier() {
        let (svc, kdf) = service(&clock, stored);
        let (outcome, _, _) = measured(&svc, &kdf, "alice", PASSWORD).await;
        assert!(
            matches!(outcome, FactorOutcome::Authenticated),
            "{stored:?}: {outcome:?}"
        );
    }
}
