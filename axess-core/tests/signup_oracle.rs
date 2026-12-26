#![cfg(feature = "testing")]
//! With hidden conflicts a taken identifier gives the response a free one
//! does, down to the session id the response sets, after the same store
//! calls and the same hashing: neither the cookie nor the time taken may say
//! which identifiers have an account.

use axess_core::testing::fixtures as common;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::service::{AuthnService, RequestAuthnService, SignupOutcome};
use axess_core::authn::store::IdentityLookup;
use axess_core::authn::types::EntityState;
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use common::{test_tenant, test_user};

/// A password that meets the default rules.
const PASSWORD: &str = "Sample2+LongEnough";

fn service() -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    service_at(common::test_clock())
}

fn service_at(
    clock: axess_core::testing::MockClock,
) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    let mut existing = test_user("u1", "alice@example.com");
    existing.status = EntityState::Active;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(existing);
    AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

fn candidate(identifier: &str) -> axess_core::authn::types::User {
    let mut user = test_user("u2", identifier);
    user.status = EntityState::Candidate;
    user
}

#[tokio::test]
async fn a_taken_identifier_rotates_the_session_id_as_a_free_one_does() {
    let svc = service();

    let free = test_session();
    let before_free = free.session_key().await;
    svc.begin_signup(candidate("bob@example.com"), None, "default", &free)
        .await
        .unwrap();
    let free_rotated = free.session_key().await != before_free;

    let taken = test_session();
    let before_taken = taken.session_key().await;
    svc.begin_signup(candidate("alice@example.com"), None, "default", &taken)
        .await
        .unwrap();
    let taken_rotated = taken.session_key().await != before_taken;

    assert!(free_rotated, "a free identifier rotates the session id");
    assert_eq!(
        taken_rotated, free_rotated,
        "the session cookie tells a taken identifier from a free one"
    );
}

/// After the response, the two sessions are in the same state and answer
/// every later signup call alike: a wrong secret is refused the same way,
/// and the signup can be begun again on both. Before, the taken session
/// stayed `Guest` and `complete_signup` said `NoFlow` where the free one
/// said `InvalidAssertion`, a second request that told the two apart.
#[tokio::test]
async fn a_taken_identifier_leaves_the_session_as_a_free_one_does() {
    use axess_core::authn::error::AuthnError;
    use axess_core::session::data::AuthState;
    let svc = service();

    let free = test_session();
    svc.begin_signup(candidate("bob@example.com"), None, "default", &free)
        .await
        .unwrap();
    let taken = test_session();
    svc.begin_signup(candidate("alice@example.com"), None, "default", &taken)
        .await
        .unwrap();

    let pending = |state: &AuthState| matches!(state, AuthState::PendingWorkflow { .. });
    assert!(
        pending(&free.auth_state().await),
        "a free identifier is pending"
    );
    assert_eq!(
        pending(&taken.auth_state().await),
        pending(&free.auth_state().await),
        "the session state tells a taken identifier from a free one"
    );

    let refused = |outcome: Result<(), AuthnError<_>>| match outcome {
        Err(AuthnError::InvalidAssertion) => "invalid assertion",
        Err(AuthnError::NoFlow) => "no flow",
        Err(_) => "another error",
        Ok(()) => "accepted",
    };
    let on_free = refused(svc.complete_signup(&free, "not the secret").await);
    let on_taken = refused(svc.complete_signup(&taken, "not the secret").await);
    assert_eq!(on_free, "invalid assertion");
    assert_eq!(
        on_taken, on_free,
        "a follow-up with a wrong secret tells a taken identifier from a free one"
    );

    let again_free = svc
        .begin_signup(candidate("bob@example.com"), None, "default", &free)
        .await
        .unwrap();
    let again_taken = svc
        .begin_signup(candidate("alice@example.com"), None, "default", &taken)
        .await
        .unwrap();
    assert!(matches!(again_free, SignupOutcome::Started(_)));
    assert!(
        matches!(again_taken, SignupOutcome::Started(_)),
        "a resubmitted taken identifier still answers as a free one: {again_taken:?}"
    );
}

/// Send a GET with `cookie` to `app`.
async fn get(app: &axum::Router, path: &str, cookie: Option<&str>) -> axum::response::Response {
    use tower::ServiceExt as _;
    let mut request = axum::http::Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(axum::http::header::COOKIE, cookie);
    }
    app.clone()
        .oneshot(request.body(axum::body::Body::empty()).unwrap())
        .await
        .unwrap()
}

/// The secret of a signup is mailed, and only the session it began in
/// completes it. When that session is not stored the response is a 500, for
/// a free identifier and a taken one alike, in place of a page that sends
/// the person to a mail that opens nothing.
#[tokio::test]
async fn a_signup_whose_session_is_not_stored_answers_500_for_every_identifier() {
    use axess_core::session::extractor::AuthSession;
    use axess_core::session::store::{MemorySessionStore, SessionStore};
    use axum::http::{StatusCode, header};

    let clock = common::test_clock();
    let store = MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone()));
    let ended = store.clone();
    let svc = service_at(clock.clone());
    let app = axess_core::testing::fixtures::serve_session_only(
        axum::Router::new()
            .route(
                "/visit",
                axum::routing::get(|session: AuthSession| async move {
                    assert!(session.set_custom("cart", 1.into()).await);
                }),
            )
            // Begins a signup in a session that is ended meanwhile.
            .route(
                "/signup/{who}",
                axum::routing::get(
                    move |axum::extract::Path(who): axum::extract::Path<String>,
                          session: AuthSession| async move {
                        ended.delete(&session.session_key().await).await.unwrap();
                        svc.begin_signup(candidate(&who), None, "default", &session)
                            .await
                            .unwrap();
                    },
                ),
            ),
        axess_core::testing::test_sessions(store).with_clock(clock),
    );

    for who in ["bob@example.com", "alice@example.com"] {
        let visit = get(&app, "/visit", None).await;
        let cookie = visit.headers()[header::SET_COOKIE].to_str().unwrap();
        let cookie = cookie.split(';').next().unwrap().to_owned();

        let answer = get(&app, &format!("/signup/{who}"), Some(&cookie)).await;

        assert_eq!(answer.status(), StatusCode::INTERNAL_SERVER_ERROR, "{who}");
    }
}

/// A service whose stores write every call to `log`, holding the active
/// `alice@example.com` and a `carol@example.com` candidate begun two days
/// before the service's clock, past every candidate lifetime.
fn logged_service(
    log: &axess_core::testing::CallLog,
) -> (
    RequestAuthnService<MockIdentityStore, MockFactorStore>,
    MockIdentityStore,
) {
    let clock = common::test_clock();
    let mut existing = test_user("u1", "alice@example.com");
    existing.status = EntityState::Active;
    let mut expired = test_user("u3", "carol@example.com");
    expired.status = EntityState::Candidate;
    expired.created_at = common::start()
        .checked_sub(axess_clock::SignedDuration::hours(48))
        .expect("two days before the reference instant");
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_call_log(log)
        .with_tenant(test_tenant())
        .with_user(existing)
        .with_user(expired);
    let svc = AuthnService::builder(identity.clone(), MockFactorStore::new().with_call_log(log))
        .with_clock(clock.clone())
        .with_kdf_executor(std::sync::Arc::new(
            axess_core::blocking::KdfExecutor::inline(),
        ))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    (svc, identity)
}

/// The store calls and the Argon2 runs of a free identifier, a taken one
/// and one held by a candidate an earlier release left are the same: the
/// begin writes no user, takes no row over and hashes the chosen password
/// once at the current cost on every path, so neither the latency of the
/// store nor that of the hash says which identifiers have an account.
#[tokio::test]
async fn a_free_a_taken_and_an_expired_candidate_identifier_make_the_same_store_calls() {
    use axess_factors::password::recording;
    let log = axess_core::testing::CallLog::new();
    let (svc, _) = logged_service(&log);
    let cost = axess_factors::Argon2Cost::default();
    let mut seen = Vec::new();
    for (id, identifier) in [
        ("u4", "bob@example.com"),
        ("u5", "alice@example.com"),
        ("u6", "carol@example.com"),
    ] {
        log.clear();
        let recording = recording::start();
        let mut user = test_user(id, identifier);
        user.status = EntityState::Candidate;
        svc.begin_signup(user, Some(PASSWORD), "default", &test_session())
            .await
            .unwrap();
        seen.push((log.calls(), recording.take()));
    }
    assert!(
        !seen[0].0.contains(&"create_user"),
        "the begin of a free identifier writes a user: {:?}",
        seen[0].0
    );
    assert_eq!(
        seen[0].1,
        vec![(cost.m_cost_kib(), cost.t_cost(), cost.p_cost())],
        "one run at the current cost"
    );
    assert_eq!(seen[1], seen[0], "a taken identifier");
    assert_eq!(
        seen[2], seen[0],
        "an identifier held by an expired candidate"
    );
}

/// Another account takes the identifier between the begin and the
/// completion: the completion answers as a wrong secret does and creates
/// nothing, whoever holds the identifier now.
#[tokio::test]
async fn an_identifier_taken_between_begin_and_complete_fails_verification() {
    use axess_core::authn::error::AuthnError;
    let log = axess_core::testing::CallLog::new();
    let (svc, identity) = logged_service(&log);
    let session = test_session();
    let mut user = test_user("u4", "bob@example.com");
    user.status = EntityState::Candidate;
    let SignupOutcome::Started(Some(verification)) = svc
        .begin_signup(user, Some(PASSWORD), "default", &session)
        .await
        .unwrap()
    else {
        panic!("a free identifier carries its secret");
    };
    let mut taker = test_user("u9", "bob@example.com");
    taker.status = EntityState::Active;
    let identity = identity.with_user(taker);

    let result = svc.complete_signup(&session, verification.secret()).await;

    assert!(
        matches!(result, Err(AuthnError::InvalidAssertion)),
        "the completion of a signup whose identifier was taken: {result:?}"
    );
    let own = IdentityLookup::get_user(&identity, &common::uid("u4"))
        .await
        .unwrap();
    assert!(
        own.is_none_or(|user| !user.status.is_active()),
        "the signup's own user was activated"
    );
}

/// The pending record is bounded by the bounds of what it carries: an
/// identifier or a display name past its limit is refused before the store
/// is asked anything and before any hash runs.
#[tokio::test]
async fn a_signup_past_the_bounds_of_its_pending_record_is_refused_first() {
    use axess_core::authn::error::AuthnError;
    use axess_core::validation::{MAX_DISPLAY_NAME_BYTES, MAX_IDENTIFIER_BYTES};
    let log = axess_core::testing::CallLog::new();
    let (svc, _) = logged_service(&log);
    let long_identifier = format!("{}@example.com", "b".repeat(MAX_IDENTIFIER_BYTES));
    let mut long_name = test_user("u7", "dave@example.com");
    long_name.display_name = "d".repeat(MAX_DISPLAY_NAME_BYTES + 1).into();
    for user in [test_user("u8", &long_identifier), long_name] {
        log.clear();
        let result = svc
            .begin_signup(user, Some(PASSWORD), "default", &test_session())
            .await;
        assert!(
            matches!(result, Err(AuthnError::InvalidAssertion)),
            "{result:?}"
        );
        assert_eq!(log.calls(), vec!["record_event"], "only the refusal row");
    }
}

/// While the audit store does not answer, a taken identifier is refused as a
/// free one is, and leaves the session as a free one leaves it: with a new id,
/// pending a signup.
#[tokio::test]
async fn an_audit_outage_tells_no_taken_identifier_from_a_free_one() {
    let mut seen = Vec::new();
    for identifier in ["bob@example.com", "alice@example.com"] {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice@example.com"));
        let svc = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock)
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        identity.arm_record_event_failure();
        let session = test_session();
        let before = session.session_key().await;

        let begun = svc
            .begin_signup(candidate(identifier), None, "default", &session)
            .await;

        assert!(begun.is_err(), "{identifier}: {begun:?}");
        let rotated = session.session_key().await != before;
        let pending = session.pending_user_id().await.is_some();
        seen.push((rotated, pending));
    }
    assert_eq!(seen[0], (true, true), "a free identifier's");
    assert_eq!(seen[1], seen[0], "a taken one's");
}
