//! What a callback may do to the login in progress: one whose `state` is not
//! the ceremony's leaves the ceremony whole on any route, one that carries
//! the ceremony's state on another registration's route still ends it, the
//! claim lock is left only by a callback whose audit row was written, a
//! callback whose session cannot hold the kind of its provider fails, and the
//! issuer a login began with is compared at the callback exactly as it was
//! configured.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test oauth_callback_state`

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::authn::AuditContext;
use axess_core::authn::AuthnError;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEventStatus, AuthEventType, AuthFailureReason};
use axess_core::authn::factor::FederatedProvider;
use axess_core::authn::service::{AuthnService, OAuthCallbackRoute};
use axess_core::session::extractor::AuthSession;
use axess_core::testing::{
    mock_authn::{MockFactorStore, MockIdentityStore},
    test_session,
};
use axess_factors::oauth::{MockOAuthProvider, OAuthError, OAuthLoginOptions, keys};

type Svc = axess_core::authn::service::RequestAuthnService<MockIdentityStore, MockFactorStore>;

/// Every key a ceremony in flight may hold in the session, the kind its
/// callback records once the provider resolves included.
const CEREMONY_KEYS: &[&str] = &[
    keys::PKCE_VERIFIER,
    keys::CSRF_STATE,
    keys::NONCE,
    keys::PROVIDER,
    keys::PROVIDER_ISSUER,
    keys::STARTED,
    keys::DPOP_KEY,
    keys::PAR_INFLIGHT,
    keys::CEREMONY_TENANT,
    keys::CEREMONY_KIND,
];

fn service(clock: &MockClock, identity: &MockIdentityStore, mocks: Vec<MockOAuthProvider>) -> Svc {
    let mut builder = AuthnService::builder(
        identity.clone().with_tenant(common::test_tenant()),
        MockFactorStore::new(),
    )
    .with_clock(clock.clone());
    for mock in mocks {
        builder = builder.with_oauth_provider(mock);
    }
    builder
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

fn idp(clock: &MockClock, name: &str) -> MockOAuthProvider {
    MockOAuthProvider::new(name)
        .with_clock(std::sync::Arc::new(clock.clone()))
        .with_user("alice", "a@example.com", vec![], vec![])
}

/// Begin a login of `name` in `session` and return the ceremony's `state`.
async fn begin_in(svc: &Svc, name: &str, session: &AuthSession) -> String {
    svc.begin_oauth_login(name, &OAuthLoginOptions::default(), session)
        .await
        .expect("begin");
    session
        .get_custom(keys::CSRF_STATE)
        .await
        .and_then(|v| v.as_str().map(str::to_owned))
        .expect("state")
}

/// What the session holds of a ceremony, key by key.
async fn ceremony(session: &AuthSession) -> Vec<Option<serde_json::Value>> {
    let mut held = Vec::with_capacity(CEREMONY_KEYS.len());
    for key in CEREMONY_KEYS {
        held.push(session.get_custom(key).await);
    }
    held
}

/// The login failures recorded with `reason`.
fn failures(identity: &MockIdentityStore, reason: &AuthFailureReason) -> usize {
    identity
        .events()
        .into_iter()
        .filter(|e| {
            e.event_type == AuthEventType::LoginAttempt
                && e.event_status == AuthEventStatus::Failure
                && e.error.as_ref() == Some(reason)
        })
        .count()
}

/// A callback whose `state` is not the ceremony's (a link someone planted,
/// opened in the browser while its user is still at the identity provider)
/// is refused as a CSRF mismatch and recorded, and the ceremony stays whole:
/// the identity provider's own callback then finishes the login.
#[tokio::test]
async fn a_callback_with_another_state_leaves_the_ceremony_for_the_real_callback() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let svc = service(&clock, &identity, vec![idp(&clock, "idp")]);
    let session = test_session();
    let state = begin_in(&svc, "idp", &session).await;
    let before = ceremony(&session).await;

    let refused = svc
        .finish_oauth_login(
            OAuthCallbackRoute::global("idp"),
            "planted-code",
            "planted-state",
            None,
            &session,
        )
        .await
        .expect_err("a callback with another state is refused");
    assert!(matches!(refused, OAuthError::CsrfMismatch), "{refused:?}");
    assert_eq!(
        ceremony(&session).await,
        before,
        "the ceremony is left whole"
    );
    assert_eq!(failures(&identity, &AuthFailureReason::CsrfMismatch), 1);

    let claims = svc
        .finish_oauth_login(
            OAuthCallbackRoute::global("idp"),
            "code",
            &state,
            None,
            &session,
        )
        .await
        .expect("the identity provider's callback finishes the login");
    assert_eq!(claims.subject.as_str(), "alice");
}

/// The state is compared before the route: a callback with another state
/// on another provider's route, or on a tenant's route for a login begun
/// with the global registration, is the same CSRF mismatch, recorded as
/// one, and leaves the ceremony whole for the identity provider's own
/// callback.
#[tokio::test]
async fn a_callback_with_another_state_on_another_route_leaves_the_ceremony() {
    let tenant = common::tid("t1");
    let routes = [
        OAuthCallbackRoute::global("other"),
        OAuthCallbackRoute::of_tenant(&tenant, "idp"),
    ];
    for route in routes {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new().with_clock(clock.clone());
        let svc = service(
            &clock,
            &identity,
            vec![
                idp(&clock, "idp"),
                idp(&clock, "other").with_failure("no code is exchanged here"),
            ],
        );
        let session = test_session();
        let state = begin_in(&svc, "idp", &session).await;
        let before = ceremony(&session).await;

        let refused = svc
            .finish_oauth_login(route, "planted-code", "planted-state", None, &session)
            .await
            .expect_err("a callback with another state is refused");
        assert!(matches!(refused, OAuthError::CsrfMismatch), "{refused:?}");
        assert_eq!(
            ceremony(&session).await,
            before,
            "the ceremony is left whole after a callback on {route:?}"
        );
        assert_eq!(failures(&identity, &AuthFailureReason::CsrfMismatch), 1);
        assert_eq!(failures(&identity, &AuthFailureReason::ProviderMismatch), 0);

        svc.finish_oauth_login(
            OAuthCallbackRoute::global("idp"),
            "code",
            &state,
            None,
            &session,
        )
        .await
        .expect("the identity provider's callback finishes the login");
    }
}

/// A mix-up arrives with the ceremony's own state, on another provider's
/// route: it is refused before any code is exchanged, recorded as a provider
/// mismatch, and the ceremony ends, so no later callback finishes it.
#[tokio::test]
async fn a_mix_up_with_the_ceremonys_state_still_ends_the_ceremony() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let svc = service(
        &clock,
        &identity,
        vec![
            idp(&clock, "idp"),
            idp(&clock, "other").with_failure("no code is exchanged here"),
        ],
    );
    let session = test_session();
    let state = begin_in(&svc, "idp", &session).await;

    let refused = svc
        .finish_oauth_login(
            OAuthCallbackRoute::global("other"),
            "code",
            &state,
            None,
            &session,
        )
        .await
        .expect_err("a callback on another provider's route is a mix-up");
    assert!(matches!(refused, OAuthError::CsrfMismatch), "{refused:?}");
    assert_eq!(failures(&identity, &AuthFailureReason::ProviderMismatch), 1);
    assert!(
        ceremony(&session).await.iter().all(Option::is_none),
        "the ceremony is cleared"
    );

    let after = svc
        .finish_oauth_login(
            OAuthCallbackRoute::global("idp"),
            "code",
            &state,
            None,
            &session,
        )
        .await
        .expect_err("an ended ceremony does not finish");
    assert!(matches!(after, OAuthError::NoFlow), "{after:?}");
}

/// A callback whose login-attempt audit row cannot be written fails, and
/// leaves no claim lock behind for `complete_oauth_login` to accept: a login
/// is completed only after its finish was recorded. The next login in the
/// same session then begins and finishes.
#[tokio::test]
async fn a_callback_whose_audit_row_fails_leaves_no_claim_lock() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let svc = service(&clock, &identity, vec![idp(&clock, "idp")]);
    let session = test_session();
    let state = begin_in(&svc, "idp", &session).await;

    identity.arm_record_event_failure();
    let refused = svc
        .finish_oauth_login(
            OAuthCallbackRoute::global("idp"),
            "code",
            &state,
            None,
            &session,
        )
        .await
        .expect_err("a login whose finish is not recorded does not finish");
    assert!(matches!(refused, OAuthError::AuditStore(_)), "{refused:?}");
    assert!(
        session.get_custom(keys::CLAIM_LOCK).await.is_none(),
        "no claim lock is left by an unrecorded finish"
    );

    identity.disarm_record_event_failure();
    let state = begin_in(&svc, "idp", &session).await;
    svc.finish_oauth_login(
        OAuthCallbackRoute::global("idp"),
        "code",
        &state,
        None,
        &session,
    )
    .await
    .expect("the next login finishes");
    assert!(
        session.get_custom(keys::CLAIM_LOCK).await.is_some(),
        "a recorded finish leaves its claim lock"
    );
}

/// A completion that is refused after its callback finished leaves nothing
/// of the ceremony in the session: neither the tenant it was bound to nor
/// the kind of its provider, which serves that one completion.
#[tokio::test]
async fn a_refused_completion_leaves_nothing_of_the_ceremony() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let svc = service(&clock, &identity, vec![idp(&clock, "idp")]);
    let session = test_session();
    svc.begin_oauth_login_in_tenant(
        "idp",
        &OAuthLoginOptions::default(),
        &common::tid("t1"),
        &session,
    )
    .await
    .expect("begin");
    let state = session.get_custom(keys::CSRF_STATE).await.expect("state");
    let claims = svc
        .finish_oauth_login(
            OAuthCallbackRoute::global("idp"),
            "code",
            state.as_str().expect("text"),
            None,
            &session,
        )
        .await
        .expect("the callback finishes");
    let left = session.get_custom(keys::CLAIM_LOCK).await.expect("a lock");
    for member in ["tenant", "kind"] {
        assert!(
            !left[member].is_null(),
            "{member} is recorded for the completion"
        );
    }

    let other = common::test_user_in_tenant("u1", "alice", "t2");
    let refused = svc.complete_oauth_login(&other, &claims, &session).await;
    assert!(
        matches!(refused, Err(AuthnError::CrossTenant)),
        "{refused:?}"
    );
    assert!(!session.is_authenticated().await);
    assert!(
        ceremony(&session).await.iter().all(Option::is_none),
        "nothing of the ceremony is left"
    );
    assert_eq!(session.get_custom(keys::CLAIM_LOCK).await, None);
}

/// A callback whose session cannot hold the kind of the provider it reached
/// fails as `NoFlow`, recorded as `provider_unavailable`, returns no claims
/// and leaves no claim lock: the login could not record what it ran
/// against. The ceremony is still in the session when the kind is recorded,
/// so it takes a node that holds sessions to a smaller custom-data limit
/// than the node the login began on: two session assemblies over one store,
/// here. A session that held the kind beside the ceremony holds the lock
/// once the ceremony is cleared, so a lock that does not fit is refused on
/// the step that sets it, in the finish module's own tests.
#[tokio::test]
async fn a_callback_whose_session_cannot_hold_the_provider_kind_fails_the_finish() {
    use axess_core::session::{Sessions, UnrecordedSessionEnds, store::MemorySessionStore};
    use axess_core::stack::{SessionOnly, Stacked};
    use axum::{
        Router,
        body::Body,
        http::{Request, header},
        routing::get,
    };
    use std::sync::Arc;
    use tower::ServiceExt;

    let clock = common::test_clock();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let svc = Arc::new(service(&clock, &identity, vec![idp(&clock, "idp")]));
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let node = |max_custom_bytes: usize| {
        Sessions::without_registry_insecure(
            store.clone(),
            axess_core::testing::test_signing_key(45),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_secure(false)
        .with_max_custom_bytes(max_custom_bytes)
    };
    let begin = {
        let svc = svc.clone();
        move |session: AuthSession| async move {
            begin_in(&svc, "idp", &session).await;
            "begun"
        }
    };
    // The identity provider's callback: it carries the ceremony's own state.
    let callback = {
        let svc = svc.clone();
        move |session: AuthSession| async move {
            let Some(state) = session
                .get_custom(keys::CSRF_STATE)
                .await
                .and_then(|v| v.as_str().map(str::to_owned))
            else {
                return "no ceremony".to_owned();
            };
            let finished = svc
                .finish_oauth_login(
                    OAuthCallbackRoute::global("idp"),
                    "code",
                    &state,
                    None,
                    &session,
                )
                .await
                .map(|claims| claims.subject);
            let lock = session.get_custom(keys::CLAIM_LOCK).await.is_some();
            format!("{finished:?} lock={lock}")
        }
    };
    // The default limit holds the ceremony; 32 bytes do not hold the kind.
    let began_on = common::serve_session_only(
        Router::<Stacked<SessionOnly>>::new().route("/begin", get(begin)),
        node(64 * 1024),
    );
    let finished_on = common::serve_session_only(
        Router::<Stacked<SessionOnly>>::new().route("/callback", get(callback)),
        node(32),
    );

    let begun = began_on
        .oneshot(Request::get("/begin").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = begun
        .headers()
        .get(header::SET_COOKIE)
        .expect("the begin stores the session")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let finished = finished_on
        .oneshot(
            Request::get("/callback")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = axum::body::to_bytes(finished.into_body(), 1 << 16)
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        "Err(NoFlow) lock=false",
        "a callback whose session cannot hold the kind fails"
    );
    assert_eq!(
        failures(&identity, &AuthFailureReason::ProviderUnavailable),
        1,
        "the refusal is recorded as the provider being unavailable"
    );
    let refused = identity
        .events()
        .into_iter()
        .filter(|e| e.event_status == AuthEventStatus::Failure)
        .count();
    assert_eq!(refused, 1, "no other check refused the callback");
}

/// The issuer a login began with is compared at the callback exactly as it
/// is configured: a provider reloaded between the begin and the callback
/// with an issuer that differs only in its spelling (a trailing slash added
/// or dropped, the default port written out, the host's case) is another
/// issuer, and the callback is refused as a provider mismatch.
#[tokio::test]
async fn an_issuer_that_differs_only_in_its_spelling_is_another_issuer() {
    let cases = [
        ("https://idp.example.org/", "https://idp.example.org"),
        ("https://idp.example.org", "https://idp.example.org/"),
        ("https://idp.example.org:443", "https://idp.example.org"),
        ("https://IDP.example.org", "https://idp.example.org"),
    ];
    for (begun_with, finished_with) in cases {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new().with_clock(clock.clone());
        let svc = service(
            &clock,
            &identity,
            vec![idp(&clock, "idp").with_issuer(begun_with)],
        );
        let session = test_session();
        let state = begin_in(&svc, "idp", &session).await;

        let reloaded = idp(&clock, "idp").with_issuer(finished_with);
        svc.reload_oauth_provider_as(
            &common::provider_admin(),
            "idp",
            FederatedProvider::Custom("idp".into()),
            async { Ok::<_, std::convert::Infallible>(reloaded) },
        )
        .await
        .expect("reload");

        let finished = svc
            .finish_oauth_login(
                OAuthCallbackRoute::global("idp"),
                "code",
                &state,
                None,
                &session,
            )
            .await;
        let Err(refused) = finished else {
            panic!("a login begun at {begun_with} finished at {finished_with}");
        };
        assert!(matches!(refused, OAuthError::CsrfMismatch), "{refused:?}");
        assert_eq!(
            failures(&identity, &AuthFailureReason::ProviderMismatch),
            1,
            "{begun_with} to {finished_with}"
        );
    }
}

/// An issuer configured with a trailing slash is stored as it is and
/// matches itself: the login begun with it finishes.
#[tokio::test]
async fn an_issuer_with_a_trailing_slash_is_kept_as_configured_and_finishes() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new().with_clock(clock.clone());
    let svc = service(
        &clock,
        &identity,
        vec![idp(&clock, "idp").with_issuer("https://idp.example.org/")],
    );
    let session = test_session();
    let state = begin_in(&svc, "idp", &session).await;
    assert_eq!(
        session.get_custom(keys::PROVIDER_ISSUER).await,
        Some(serde_json::Value::String("https://idp.example.org/".into())),
        "the issuer is stored as configured"
    );

    svc.finish_oauth_login(
        OAuthCallbackRoute::global("idp"),
        "code",
        &state,
        None,
        &session,
    )
    .await
    .expect("the same issuer finishes the login");
}

/// A stored PKCE verifier no login of this service writes (too short, or with
/// a character RFC 7636 does not allow) is refused before the provider is
/// asked: the failure is recorded and the ceremony ends.
#[tokio::test]
async fn a_stored_verifier_outside_the_rfc_ends_the_ceremony() {
    for verifier in ["v".repeat(42), format!("{} ", "v".repeat(43))] {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new().with_clock(clock.clone());
        let svc = service(&clock, &identity, vec![idp(&clock, "idp")]);
        let session = test_session();
        let state = begin_in(&svc, "idp", &session).await;
        assert!(
            session
                .set_custom(keys::PKCE_VERIFIER, verifier.clone().into())
                .await
        );

        let route = OAuthCallbackRoute::global("idp");
        let refused = svc
            .finish_oauth_login(route, "code", &state, None, &session)
            .await;

        assert!(
            matches!(refused, Err(OAuthError::InvalidParameter)),
            "{verifier:?}: {refused:?}"
        );
        let reason = AuthFailureReason::PkceVerifierInvalid;
        assert_eq!(failures(&identity, &reason), 1);
        assert!(ceremony(&session).await.iter().all(Option::is_none));
    }
}

/// A provider may set how long a login takes, up to the ten minutes RFC 6749
/// recommends for an authorization code: a longer one is cut to that, with a
/// warning, and ten minutes themselves are taken as set.
#[tokio::test]
async fn a_providers_login_time_is_cut_to_ten_minutes_with_a_warning() {
    let secs = std::time::Duration::from_secs;
    for (configured, allowed, warned) in [(300, 300, false), (600, 600, false), (601, 600, true)] {
        for (age, admitted) in [(allowed, true), (allowed + 1, false)] {
            let clock = common::test_clock();
            let identity = MockIdentityStore::new().with_clock(clock.clone());
            let slow = idp(&clock, "idp").with_ceremony_timeout(secs(configured));
            let svc = service(&clock, &identity, vec![slow]);
            let session = test_session();
            let state = begin_in(&svc, "idp", &session).await;
            clock.advance_secs(age);
            let capture = axess_testing::mock_tracing::TracingCapture::install();

            let route = OAuthCallbackRoute::global("idp");
            let res = svc
                .finish_oauth_login(route, "code", &state, None, &session)
                .await;

            let case = format!("{configured} s configured, {age} s old");
            match res {
                Ok(_) => assert!(admitted, "{case}"),
                Err(OAuthError::Expired) => assert!(!admitted, "{case}"),
                Err(other) => panic!("{case}: {other:?}"),
            }
            let told = capture.contains_at_level(tracing::Level::WARN, "ceremony_timeout exceeds");
            assert_eq!(told, warned, "{case}: {:?}", capture.events());
        }
    }
}
