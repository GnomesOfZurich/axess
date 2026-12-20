#![cfg(feature = "testing")]
//! Every refusal on the password form spends the same Argon2 work, counted
//! run by run with the parameters each ran at, never by the wall clock: an
//! unknown identifier, a wrong password against a current hash, a wrong
//! password against a hash under the previous cost, a throttled guess and a
//! locked account each spend one run at the current cost and one at the
//! previous cost, in two executor jobs, and so does an account closed
//! between the lookup and the password. A right password against a previous
//! hash spends the same, its check and its rehash at the current cost. A
//! stored hash under a cost the service does not name, or one that is not
//! Argon2id, is never checked: it is answered as an unknown identifier is,
//! in the same work, and audited and counted as unusable.

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEventStatus, AuthEventType, AuthFailureReason};
use axess_core::authn::factor::{
    FactorConfig, FactorKind, PasswordConfig, PasswordRules, ZeroizedString,
};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::store::FactorStore as _;
use axess_core::authn::types::{EntityState, StatusDetail};
use axess_core::authn::types::{LockoutPolicy, Throttle};
use axess_core::blocking::KdfExecutor;
use axess_core::metrics::MetricSinks;
use axess_core::testing::{
    RecordingMetrics,
    mock_authn::{CallLog, MockFactorStore, MockIdentityStore},
    test_session,
};
use axess_factors::Argon2Cost;
use axess_factors::password::recording::{self, Parameters};
use axess_testing::mock_tracing::TracingCapture;
use common::{password_method, start, test_tenant, test_user, uid, user_scope};
use std::sync::Arc;
use std::time::Duration;

const PASSWORD: &str = "Sample2+";

/// A cost above the library's, as a deployment that raised it holds.
fn raised() -> Argon2Cost {
    Argon2Cost::new(20 * 1024, 2, 1).expect("a cost above the floor")
}

fn params(cost: Argon2Cost) -> Parameters {
    (cost.m_cost_kib(), cost.t_cost(), cost.p_cost())
}

fn hash_at(cost: Argon2Cost) -> String {
    axess_factors::hash_password_with_salt_and_cost(PASSWORD, &[7u8; 16], cost)
}

struct Rig {
    svc: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    identity: MockIdentityStore,
    factors: MockFactorStore,
    kdf: Arc<KdfExecutor>,
    clock: MockClock,
    metrics: Arc<RecordingMetrics>,
}

/// A service at the raised cost with the library default as the previous
/// one (its own default), holding `alice` with a hash made at `stored`.
fn rig(clock: &MockClock, stored: Argon2Cost, policy: LockoutPolicy) -> Rig {
    rig_with_hash(clock, &hash_at(stored), policy, None)
}

/// [`rig`] with the stored hash given as text and the stores' calls written
/// to `log` when one is given.
fn rig_with_hash(
    clock: &MockClock,
    stored: &str,
    policy: LockoutPolicy,
    log: Option<&CallLog>,
) -> Rig {
    let mut identity = MockIdentityStore::new().with_clock(clock.clone());
    if let Some(log) = log {
        identity = identity.with_call_log(log);
    }
    let identity = identity
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"))
        .with_lockout_policy(policy);
    let mut factors = MockFactorStore::new();
    if let Some(log) = log {
        factors = factors.with_call_log(log);
    }
    let factors = factors
        .with_factor(
            user_scope(),
            FactorConfig::Password(PasswordConfig {
                hash: ZeroizedString::new(stored),
                rules: PasswordRules::default(),
                password_id: None,
            }),
        )
        .with_method(&uid("u1"), password_method());
    let kdf = Arc::new(KdfExecutor::inline());
    let metrics = Arc::new(RecordingMetrics::default());
    let svc = AuthnService::builder(identity.clone(), factors.clone())
        .with_clock(clock.clone())
        .with_kdf_executor(kdf.clone())
        .with_argon2_cost(raised())
        .with_metrics(MetricSinks::noop().with_factors(metrics.clone()))
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    Rig {
        svc,
        identity,
        factors,
        kdf,
        clock: clock.clone(),
        metrics,
    }
}

fn wide_policy() -> LockoutPolicy {
    LockoutPolicy {
        max_attempts: 100,
        ..LockoutPolicy::default()
    }
    .without_throttle()
}

/// The Argon2 runs and executor jobs of one `login_with_password`, with the
/// answer it gave. The dummy hashes are made before measuring.
async fn measured(
    r: &Rig,
    identifier: &str,
    password: &str,
) -> (FactorOutcome, Vec<Parameters>, u64) {
    r.svc.burn_password_check("warm").await.unwrap();
    let recording = recording::start();
    let jobs = r.kdf.jobs_started();
    let outcome = r
        .svc
        .login_with_password(identifier, "default", password, &test_session())
        .await
        .unwrap();
    let mut runs = recording.take();
    runs.sort_unstable();
    (outcome, runs, r.kdf.jobs_started() - jobs)
}

/// The work every refusal spends: one run at each cost, two jobs.
fn refusal_work() -> (Vec<Parameters>, u64) {
    let mut runs = vec![params(raised()), params(Argon2Cost::default())];
    runs.sort_unstable();
    (runs, 2)
}

#[tokio::test]
async fn every_refusal_on_the_password_form_spends_the_same_argon2_work() {
    let clock = common::test_clock();
    let want = refusal_work();

    let r = rig(&clock, raised(), wide_policy());
    let (outcome, runs, jobs) = measured(&r, "nobody", "wrong").await;
    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "{outcome:?}"
    );
    assert_eq!((runs, jobs), want, "an unknown identifier");

    let (outcome, runs, jobs) = measured(&r, "alice", "wrong").await;
    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "{outcome:?}"
    );
    assert_eq!(
        (runs, jobs),
        want,
        "a wrong password against a current hash"
    );

    let r = rig(&clock, Argon2Cost::default(), wide_policy());
    let (outcome, runs, jobs) = measured(&r, "alice", "wrong").await;
    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "{outcome:?}"
    );
    assert_eq!(
        (runs, jobs),
        want,
        "a wrong password against a hash under the previous cost"
    );
}

#[tokio::test]
async fn a_throttled_guess_spends_the_same_argon2_work() {
    let clock = common::test_clock();
    let policy = LockoutPolicy {
        max_attempts: 100,
        throttle: Some(Throttle {
            first_delay: Duration::from_secs(60),
            ..Throttle::default()
        }),
        ..LockoutPolicy::default()
    };
    let r = rig(&clock, raised(), policy);
    // One wrong guess earns a delay; the next, at the same instant, is
    // throttled before any hash of its own runs.
    let _ = measured(&r, "alice", "wrong").await;
    let (outcome, runs, jobs) = measured(&r, "alice", "wrong").await;
    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "{outcome:?}"
    );
    assert_eq!((runs, jobs), refusal_work(), "a throttled guess");
}

#[tokio::test]
async fn a_locked_account_spends_the_same_argon2_work() {
    let clock = common::test_clock();
    let policy = LockoutPolicy {
        max_attempts: 2,
        duration: Some(Duration::from_secs(900)),
        ..LockoutPolicy::default()
    }
    .without_throttle();
    let r = rig(&clock, raised(), policy);
    for _ in 0..2 {
        let _ = measured(&r, "alice", "wrong").await;
    }
    let (outcome, runs, jobs) = measured(&r, "alice", PASSWORD).await;
    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "a locked account answers as a wrong password: {outcome:?}"
    );
    assert_eq!((runs, jobs), refusal_work(), "a locked account");
    let _ = &r.clock;
}

#[tokio::test]
async fn a_right_password_against_a_previous_hash_spends_its_check_and_its_rehash() {
    let clock = common::test_clock();
    let r = rig(&clock, Argon2Cost::default(), wide_policy());
    let (outcome, runs, jobs) = measured(&r, "alice", PASSWORD).await;
    assert!(
        matches!(outcome, FactorOutcome::Authenticated),
        "{outcome:?}"
    );
    assert_eq!((runs, jobs), refusal_work(), "the check and the rehash");
    let stored = match r
        .factors
        .load_factor(&user_scope(), FactorKind::Password)
        .await
        .unwrap()
    {
        Some(FactorConfig::Password(cfg)) => {
            let hash: &str = cfg.hash.as_ref();
            hash.to_owned()
        }
        other => panic!("no password row: {other:?}"),
    };
    assert!(
        !axess_factors::password_needs_rehash_for(&stored, raised()),
        "the hash is at the current cost after the login"
    );
}

/// Without a previous cost a refusal spends one run at the current cost;
/// the opt-out is for a deployment whose hashes are all current.
#[tokio::test]
async fn without_a_previous_cost_a_refusal_spends_one_run() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let kdf = Arc::new(KdfExecutor::inline());
    let svc = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_kdf_executor(kdf.clone())
        .with_argon2_cost(raised())
        .without_previous_argon2_costs()
        .allow_plaintext_factor_secrets()
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    svc.burn_password_check("warm").await.unwrap();
    let recording = recording::start();
    let jobs = kdf.jobs_started();
    let _ = svc
        .login_with_password("nobody", "default", "wrong", &test_session())
        .await
        .unwrap();
    assert_eq!(recording.take(), vec![params(raised())]);
    assert_eq!(kdf.jobs_started() - jobs, 1);
}

/// A cost that is neither the current nor the previous one, as a
/// deployment that changed its cost twice and named only the last change
/// holds.
fn third() -> Argon2Cost {
    Argon2Cost::new(21 * 1024, 2, 1).expect("a cost above the floor")
}

/// A bcrypt hash, as an account imported from another system carries.
const BCRYPT_HASH: &str = "$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW";

/// Whether `r`'s audit holds a failed password check that names the stored
/// hash as unusable, and how often the metric fired.
fn unusable_seen(r: &Rig) -> (bool, u64) {
    let row = r.identity.events().iter().any(|e| {
        e.event_type == AuthEventType::FactorVerified
            && e.error == Some(AuthFailureReason::PasswordHashUnusable)
    });
    (row, r.metrics.count("password_hash_unusable"))
}

/// A stored hash under a cost the service does not name is never verified:
/// the right password and a wrong one are both answered as an unknown
/// identifier is, in the same work, with a failed row that names the hash
/// as unusable and the metric, so the operator resets the account.
#[tokio::test]
async fn a_hash_under_a_cost_the_service_does_not_name_answers_as_an_unknown_identifier() {
    let clock = common::test_clock();
    for password in ["wrong", PASSWORD] {
        let r = rig(&clock, third(), wide_policy());
        let (outcome, runs, jobs) = measured(&r, "alice", password).await;
        assert!(
            matches!(outcome, FactorOutcome::InvalidCredential),
            "{password}: {outcome:?}"
        );
        assert_eq!(
            (runs, jobs),
            refusal_work(),
            "{password}: the work of an unknown identifier, no run at the stored cost"
        );
        assert_eq!(unusable_seen(&r), (true, 1), "{password}");
    }
}

/// A stored value that is not an Argon2id hash (a bcrypt import, a row that
/// does not parse) is answered as an unknown identifier is: the same work,
/// a failed row that names it unusable, and the metric.
#[tokio::test]
async fn a_stored_hash_that_is_not_argon2id_answers_as_an_unknown_identifier() {
    let clock = common::test_clock();
    for stored in ["not a phc string", BCRYPT_HASH] {
        let r = rig_with_hash(&clock, stored, wide_policy(), None);
        let (outcome, runs, jobs) = measured(&r, "alice", "wrong").await;
        assert!(
            matches!(outcome, FactorOutcome::InvalidCredential),
            "{stored}: {outcome:?}"
        );
        assert_eq!((runs, jobs), refusal_work(), "{stored}");
        assert_eq!(unusable_seen(&r), (true, 1), "{stored}");
    }
}

/// A refusal against an unusable hash is signalled by its audit row and the
/// metric, and writes no warning: the guess is given back, so neither the
/// lockout nor the throttle bounds how often an unauthenticated caller who
/// names the account repeats it, and a log line per attempt would be theirs
/// to write.
#[tokio::test]
async fn a_refusal_against_an_unusable_hash_writes_no_warning() {
    let clock = common::test_clock();
    let r = rig_with_hash(&clock, BCRYPT_HASH, wide_policy(), None);
    r.svc.burn_password_check("warm").await.unwrap();
    let capture = TracingCapture::install();
    for _ in 0..3 {
        let outcome = r
            .svc
            .login_with_password("alice", "default", "wrong", &test_session())
            .await
            .unwrap();
        assert!(
            matches!(outcome, FactorOutcome::InvalidCredential),
            "{outcome:?}"
        );
    }
    let loud: Vec<String> = capture
        .events()
        .iter()
        .filter(|e| e.level == tracing::Level::WARN || e.level == tracing::Level::ERROR)
        .map(ToString::to_string)
        .collect();
    assert!(loud.is_empty(), "{loud:?}");
    assert_eq!(r.metrics.count("password_hash_unusable"), 3);
}

/// The failed row of a password refusal carries the request's context, as
/// every other row does, whether the password was checked against a current
/// hash or refused against an unusable one: an operator groups either by the
/// address, the user agent and the request it came from.
#[tokio::test]
async fn a_refused_password_row_carries_the_request_context() {
    let clock = common::test_clock();
    let ip = std::net::IpAddr::from([192, 0, 2, 7]);
    for stored in [hash_at(raised()), BCRYPT_HASH.to_owned()] {
        let r = rig_with_hash(&clock, &stored, wide_policy(), None);
        let svc = r
            .svc
            .with_audit_context(RequestAudit::for_test(AuditContext {
                ip_address: Some(ip),
                user_agent: Some("Mozilla/5.0".to_owned()),
                request_id: Some("req-7f3a".to_owned()),
                ..AuditContext::default()
            }));
        let outcome = svc
            .login_with_password("alice", "default", "wrong", &test_session())
            .await
            .unwrap();
        assert!(
            matches!(outcome, FactorOutcome::InvalidCredential),
            "{stored}: {outcome:?}"
        );
        let events = r.identity.events();
        let row = events
            .iter()
            .find(|e| {
                e.event_type == AuthEventType::FactorVerified
                    && e.event_status == AuthEventStatus::Failure
            })
            .expect("a failed password row");
        assert_eq!(
            (
                row.ip_address,
                row.user_agent.as_deref(),
                row.request_id.as_deref()
            ),
            (Some(ip), Some("Mozilla/5.0"), Some("req-7f3a")),
            "{stored}"
        );
    }
}

/// A wrong password against a hash under the current cost, or under the
/// previous one, is checked: the shared work, a wrong-password row and no
/// unusable row or metric.
#[tokio::test]
async fn a_hash_under_the_current_or_the_previous_cost_is_checked() {
    let clock = common::test_clock();
    for stored in [raised(), Argon2Cost::default()] {
        let r = rig(&clock, stored, wide_policy());
        let (outcome, runs, jobs) = measured(&r, "alice", "wrong").await;
        assert!(
            matches!(outcome, FactorOutcome::InvalidCredential),
            "{outcome:?}"
        );
        assert_eq!((runs, jobs), refusal_work(), "a wrong password");
        assert_eq!(unusable_seen(&r), (false, 0), "{stored:?}");
        let (outcome, _, _) = measured(&r, "alice", PASSWORD).await;
        assert!(
            matches!(outcome, FactorOutcome::Authenticated),
            "{stored:?}: {outcome:?}"
        );
    }
}

/// The account is closed after the lookup and before the password is
/// checked: the check before the step refuses it with no hash of its own,
/// and the refusal spends the work every other refusal spends.
#[tokio::test]
async fn an_account_closed_before_the_password_spends_the_same_argon2_work() {
    let clock = common::test_clock();
    let log = CallLog::new();
    let r = rig_with_hash(&clock, &hash_at(raised()), wide_policy(), Some(&log));
    let identity = r.identity.clone();
    // The lookup in `begin_login` reads the status and then the methods; the
    // account is closed at that read, after the status said `Active`.
    log.on("available_methods", move || {
        let mut closed = test_user("u1", "alice");
        closed.status = EntityState::Terminated(StatusDetail::closure("closed", start()));
        let _ = identity.clone().with_user(closed);
    });
    let (outcome, runs, jobs) = measured(&r, "alice", PASSWORD).await;
    assert!(
        matches!(outcome, FactorOutcome::InvalidCredential),
        "a closed account answers as a wrong password: {outcome:?}"
    );
    assert_eq!(
        (runs, jobs),
        refusal_work(),
        "an account closed before the password"
    );
    let refused_at_the_step = r.identity.events().iter().any(|e| {
        e.event_type == AuthEventType::FactorVerified
            && e.error == Some(AuthFailureReason::NotActive)
    });
    assert!(
        refused_at_the_step,
        "the check before the step refused it, not the lookup: {:?}",
        r.identity.events()
    );
}

/// A password over `MAX_PASSWORD_BYTES` is refused by the stored-hash path
/// before Argon2 runs, and the paths without a stored hash refuse it the
/// same way: an unknown identifier and a known user, under a current or a
/// previous hash, get the same answer, the same executor jobs and no
/// Argon2 run, so the length check cannot tell them apart.
#[tokio::test]
async fn an_over_length_password_costs_a_known_and_an_unknown_user_alike() {
    let clock = common::test_clock();
    let long = "a".repeat(axess_core::validation::MAX_PASSWORD_BYTES + 1);

    let r = rig(&clock, raised(), wide_policy());
    let unknown = measured(&r, "nobody", &long).await;
    let known = measured(&r, "alice", &long).await;
    let r = rig(&clock, Argon2Cost::default(), wide_policy());
    let known_previous = measured(&r, "alice", &long).await;

    for (what, (outcome, runs, jobs)) in [
        ("an unknown identifier", unknown),
        ("a known user under the current cost", known),
        ("a known user under the previous cost", known_previous),
    ] {
        assert!(
            matches!(outcome, FactorOutcome::InvalidCredential),
            "{what}: {outcome:?}"
        );
        assert_eq!((runs, jobs), (Vec::new(), 2), "{what}");
    }

    // At the cap the password is checked as any other: the refusal's work.
    let at_cap = "a".repeat(axess_core::validation::MAX_PASSWORD_BYTES);
    let r = rig(&clock, raised(), wide_policy());
    let (_, runs, jobs) = measured(&r, "nobody", &at_cap).await;
    assert_eq!(
        (runs, jobs),
        refusal_work(),
        "an unknown identifier at the cap"
    );
}
