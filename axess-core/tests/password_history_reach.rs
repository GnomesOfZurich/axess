#![cfg(feature = "testing")]
//! How far back a password reset looks for a reused password: exactly as
//! many passwords as the rules name, the one in use among them.

use axess_clock::testing::MockClock;
use axess_core::testing::fixtures as common;

use axess_core::authn::factor::{
    FactorConfig, FactorKind, PasswordConfig, PasswordRules, ZeroizedString,
};
use axess_core::authn::service::AuthnService;
use axess_core::authn::store::{FactorStore, IdentityPasswordHistory};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::testing::mock_authn::{CallLog, MockFactorStore, MockIdentityStore};
use axess_core::testing::test_session;
use common::{password_config, password_method, test_tenant, test_user, uid, user_scope};
use std::time::Duration;

const OLDEST: &str = "Oldest-password-1";
const OLDER: &str = "Older-password-2";
const IN_USE: &str = "Current-password-3";

/// Whether a reset to `password` goes through under a history of
/// `history_count`, and how often the stored history was read for it.
///
/// The password in use was installed before the store kept a history, so the
/// stored history holds the two older ones only.
async fn reset(clock: &MockClock, history_count: usize, password: &str) -> (bool, usize) {
    let log = CallLog::new();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        .with_password_rules(
            &test_tenant().id,
            PasswordRules {
                history_count,
                ..PasswordRules::default()
            },
        )
        .with_call_log(&log);
    for old in [OLDEST, OLDER] {
        identity
            .record_password_hash(&uid("u1"), &axess_factors::generate_password_hash(old))
            .await
            .unwrap();
    }
    let svc = AuthnService::builder(
        identity,
        MockFactorStore::new().with_factor(user_scope(), password_config(IN_USE)),
    )
    .with_clock(clock.clone())
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let token = svc
        .begin_password_reset("alice", "default", Duration::from_secs(300))
        .await
        .unwrap()
        .expect("token");
    log.clear();
    let done = svc
        .complete_password_reset(&uid("u1"), &token, password)
        .await
        .unwrap();
    let calls = log.calls();
    let reads = calls.iter().filter(|call| **call == "password_history");
    (done, reads.count())
}

#[tokio::test]
async fn a_password_past_the_reach_of_the_rules_may_be_used_again() {
    let clock = common::test_clock();
    assert!(
        !reset(&clock, 2, IN_USE).await.0,
        "the password in use counts"
    );
    assert!(
        !reset(&clock, 2, OLDER).await.0,
        "the one before it is the second"
    );
    assert!(
        reset(&clock, 2, OLDEST).await.0,
        "the third is out of reach"
    );
}

/// The one read is for the newest entry, which tells whether the history
/// holds the password in use. With a reach of one there is nothing older to
/// compare, so the history is not read for that.
#[tokio::test]
async fn a_reach_of_one_compares_the_password_in_use_only() {
    let clock = common::test_clock();
    assert_eq!(reset(&clock, 1, IN_USE).await, (false, 1));
    assert_eq!(reset(&clock, 1, OLDER).await, (true, 1));
}

/// A login that hashes the password in use anew, at a higher cost, does not
/// make it count twice: the one before it is still the second.
#[tokio::test]
async fn a_password_hashed_anew_counts_once() {
    let clock = common::test_clock();
    let at_first = axess_factors::generate_password_hash(IN_USE);
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        .with_password_rules(
            &test_tenant().id,
            PasswordRules {
                history_count: 2,
                ..PasswordRules::default()
            },
        );
    for hash in [
        axess_factors::generate_password_hash(OLDER),
        at_first.clone(),
    ] {
        identity
            .record_password_hash(&uid("u1"), &hash)
            .await
            .unwrap();
    }
    let in_use = FactorConfig::Password(PasswordConfig {
        hash: ZeroizedString::new(at_first.clone()),
        rules: PasswordRules::default(),
        password_id: None,
    });
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), in_use)
        .with_method(&uid("u1"), password_method());
    let svc = AuthnService::builder(identity, factors.clone())
        .with_clock(clock.clone())
        .without_password_reset_cooldown()
        .with_argon2_cost(axess_factors::Argon2Cost::new(20 * 1024, 2, 1).expect("a cost"))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    svc.login_with_password("alice", "default", IN_USE, &test_session())
        .await
        .expect("a login");
    let stored = factors
        .load_factor(&user_scope(), FactorKind::Password)
        .await
        .expect("the factor");
    let Some(FactorConfig::Password(stored)) = stored else {
        panic!("a password factor");
    };
    assert_ne!(*stored.hash, *at_first, "the login hashed it anew");

    for used in [IN_USE, OLDER] {
        let token = svc
            .begin_password_reset("alice", "default", Duration::from_secs(300))
            .await
            .unwrap()
            .expect("token");
        let done = svc.complete_password_reset(&uid("u1"), &token, used).await;
        assert!(!done.unwrap(), "{used} is one of the last two");
    }
}
