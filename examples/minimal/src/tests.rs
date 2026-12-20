//! The login handler's refusals: what an unknown user, a locked account and
//! a throttled guess are answered with, and what each costs.

use super::*;
use axess::authn::AuditContext;

/// The service, with a counted executor for its password checks.
fn counted_service() -> (
    Arc<AuthnService<InMemoryBackend, InMemoryBackend>>,
    Arc<axess::blocking::KdfExecutor>,
    axess_core::testing::MockClock,
) {
    let clock = axess_core::testing::MockClock::at_reference();
    let kdf = Arc::new(axess::blocking::KdfExecutor::inline());
    let backend = InMemoryBackend::new()
        .with_clock(clock.clone())
        .with_default_tenant("default", "Default tenant")
        .with_user_password("alice", "default", "Sample2+");
    let service = AuthnService::builder_from_backend(backend)
        .with_clock(clock.clone())
        .with_kdf_executor(kdf.clone())
        .with_registry(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
        .build();
    (Arc::new(service), kdf, clock)
}

/// Refuse a wrong password for `username` and return the status.
async fn refuse(
    service: &Arc<AuthnService<InMemoryBackend, InMemoryBackend>>,
    username: &str,
) -> StatusCode {
    let form = LoginForm {
        username: username.to_string(),
        password: "not the password".to_string(),
    };
    login(
        axess_core::testing::test_session(),
        App(service.clone()),
        RequestAudit::for_test(AuditContext::default()),
        LimitedLogin(Json(form)),
    )
    .await
    .into_response()
    .status()
}

/// An unknown username costs exactly one password check, as a known one
/// does, so the two cannot be told apart by how long the check takes.
#[tokio::test]
async fn an_unknown_user_costs_one_password_check_like_a_known_one() {
    let (service, kdf, _) = counted_service();

    let before = kdf.jobs_started();
    assert_eq!(refuse(&service, "alice").await, StatusCode::UNAUTHORIZED);
    let known = kdf.jobs_started() - before;

    let before = kdf.jobs_started();
    assert_eq!(refuse(&service, "mallory").await, StatusCode::UNAUTHORIZED);
    let unknown = kdf.jobs_started() - before;

    assert_eq!(known, 1, "a known user's refusal");
    assert_eq!(unknown, known, "an unknown user's refusal");
}

/// One check each is the same cost only when the two checks are as heavy:
/// the Argon2 run of an unknown user's refusal has the memory, time and
/// parallelism parameters of a known user's. The parameters are what the
/// work is, on any machine and under any load; a comparison of elapsed time
/// says the same only on an idle one. The executor is inline, so every run
/// is recorded on this thread.
#[tokio::test]
async fn an_unknown_user_spends_the_argon2_work_of_a_known_one() {
    use axess_factors::password::recording;

    let (service, _, _) = counted_service();
    // The hash an unknown user is checked against is made once per service;
    // make it before measuring.
    refuse(&service, "nobody").await;
    let recording = recording::start();

    refuse(&service, "alice").await;
    let known = recording.take();
    refuse(&service, "mallory").await;
    let unknown = recording.take();

    assert_eq!(known.len(), 1, "a known user's refusal: {known:?}");
    assert_eq!(unknown, known, "an unknown user's refusal");
}

#[tokio::test]
async fn a_locked_account_gets_the_wrong_password_answer() {
    let reply = locked_reply(Some("tomorrow"));
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    let body = axum::body::to_bytes(reply.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"invalid credentials");
}

/// The whole answer to a wrong password for `username`: status, headers
/// and body, so two answers can be compared byte for byte.
async fn answer(
    service: &Arc<AuthnService<InMemoryBackend, InMemoryBackend>>,
    username: &str,
) -> (StatusCode, axum::http::HeaderMap, axum::body::Bytes) {
    let form = LoginForm {
        username: username.to_string(),
        password: "not the password".to_string(),
    };
    let reply = login(
        axess_core::testing::test_session(),
        App(service.clone()),
        RequestAudit::for_test(AuditContext::default()),
        LimitedLogin(Json(form)),
    )
    .await
    .into_response();
    let (parts, body) = reply.into_parts();
    let body = axum::body::to_bytes(body, 1024).await.unwrap();
    (parts.status, parts.headers, body)
}

/// A guess the throttle refuses (a second wrong password inside the
/// delay) is answered as the wrong password before it was, byte for
/// byte and at the cost of one password check, so the throttle does
/// not say which usernames exist: only an account that exists can be
/// throttled. The clock is frozen, so the second guess lands inside the
/// delay whatever the machine is doing.
#[tokio::test]
async fn a_throttled_guess_is_answered_as_a_wrong_password() {
    let clock = axess_core::testing::MockClock::at_reference();
    let kdf = Arc::new(axess::blocking::KdfExecutor::inline());
    let backend = InMemoryBackend::new()
        .with_clock(clock.clone())
        .with_default_tenant("default", "Default tenant")
        .with_user_password("alice", "default", "Sample2+");
    let audit = backend.identity_store().clone();
    let service = Arc::new(
        AuthnService::builder_from_backend(backend)
            .with_clock(clock)
            .with_kdf_executor(kdf.clone())
            .build(),
    );

    let before = kdf.jobs_started();
    let wrong = answer(&service, "alice").await;
    let wrong_checks = kdf.jobs_started() - before;

    let before = kdf.jobs_started();
    let throttled = answer(&service, "alice").await;
    let throttled_checks = kdf.jobs_started() - before;

    let throttled_rows = audit
        .events()
        .iter()
        .filter(|e| e.error == Some(axess::authn::AuthFailureReason::Throttled))
        .count();
    assert_eq!(throttled_rows, 1, "the second guess was throttled");
    assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        throttled, wrong,
        "a throttled guess is answered as a wrong password is"
    );
    assert_eq!(wrong_checks, 1, "a wrong password costs one check");
    assert_eq!(
        throttled_checks, wrong_checks,
        "a throttled guess spends the one password check"
    );
}

// ── The login limit ──────────────────────────────────────────────────────────

/// The served stack around the login route, as `main` builds it, for a test
/// that sends from many peers, with its sessions on the service's clock.
fn served(service: Service, clock: &axess_core::testing::MockClock) -> Router {
    let mut key = [0u8; 32];
    for (byte, n) in key.iter_mut().zip(1u8..) {
        *byte = n;
    }
    let signing_key = SigningKey::try_from(key).expect("key");
    let sessions = service
        .sessions(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            signing_key,
        )
        .expect("sessions")
        .with_secure(false);
    let routes: Router<Stacked<SessionOnly, Service>> =
        Router::new().route("/login", login_route());
    let stack = AuthStack::new(service, Edge::new(TrustedProxies::loopback_only()));
    let app = stack
        .session_without_csrf(routes)
        .sessions(sessions, axess::SessionPrincipals::session())
        .expect("stack");
    stack
        .edge(app)
        .serve()
        .into_test_router("127.0.0.1:1".parse().expect("peer"))
}

/// The status of one login from peer `198.51.100.{peer}`.
async fn post_login(app: &Router, peer: u8, content_type: &str, body: String) -> StatusCode {
    use tower::ServiceExt as _;
    let mut request = axum::http::Request::post("/login")
        .header("content-type", content_type)
        .body(axum::body::Body::from(body))
        .expect("request");
    request
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [198, 51, 100, peer],
            4000,
        ))));
    app.clone()
        .oneshot(request)
        .await
        .expect("infallible")
        .status()
}

fn guess(username: &str, n: u8) -> String {
    format!(r#"{{"username":"{username}","password":"guess-{n}"}}"#)
}

/// Ten wrong passwords for one username from ten addresses spend that
/// account's budget: an eleventh address is refused for the name and
/// admitted for another.
#[tokio::test]
async fn logins_for_one_name_from_many_addresses_spend_one_budget() {
    let (service, _, clock) = counted_service();
    let app = served(service, &clock);
    for peer in 1..=10 {
        let status = post_login(&app, peer, "application/json", guess("alice", peer)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "guess from peer {peer}");
    }
    assert_eq!(
        post_login(&app, 11, "application/json", guess("alice", 11)).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        post_login(&app, 11, "application/json", guess("bob", 11)).await,
        StatusCode::UNAUTHORIZED,
        "another name keeps its own budget"
    );
}

/// A body both form and JSON extractors accept is read as the handler reads
/// it, as JSON: it counts on the name the handler logs in and on no other.
#[tokio::test]
async fn a_polyglot_body_counts_on_the_name_the_handler_reads() {
    let (service, _, clock) = counted_service();
    let app = served(service, &clock);
    let polyglot = "application/x-www-form-urlencoded+json";
    for peer in 1..=10 {
        let body =
            format!(r#"{{"username":"alice","password":"guess-{peer}","x":"&username=r-{peer}"}}"#);
        assert_eq!(
            post_login(&app, peer, polyglot, body).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        post_login(&app, 11, "application/json", guess("alice", 11)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the polyglot logins spent alice's budget"
    );
    assert_eq!(
        post_login(&app, 11, "application/json", guess("r-3", 11)).await,
        StatusCode::UNAUTHORIZED,
        "and drew on no other name's"
    );
}

/// A repeated username gets the derived form's 422 and is limited per
/// address: the named account's budget is untouched.
#[tokio::test]
async fn a_repeated_username_is_refused_and_limited_per_address() {
    let (service, _, clock) = counted_service();
    let app = served(service, &clock);
    let repeated =
        |n: u8| format!(r#"{{"username":"r-{n}","username":"alice","password":"guess-{n}"}}"#);
    for n in 1..=10 {
        assert_eq!(
            post_login(&app, 1, "application/json", repeated(n)).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    assert_eq!(
        post_login(&app, 1, "application/json", repeated(11)).await,
        StatusCode::TOO_MANY_REQUESTS,
        "the eleventh from one address spends that address's budget"
    );
    assert_eq!(
        post_login(&app, 2, "application/json", guess("alice", 2)).await,
        StatusCode::UNAUTHORIZED,
        "alice's own budget is whole"
    );
}

// ── The profile ──────────────────────────────────────────────────────────────

/// `main` runs under the strict profile: the profile it reads, `PROFILE`,
/// is the strict one, and the service it builds from that profile's values
/// is held to it.
#[test]
fn main_runs_under_the_strict_profile() {
    assert_eq!(PROFILE, SecurityProfile::Strict);

    let clock = axess_core::testing::MockClock::at_reference();
    let values = PROFILE.values();
    let service = authn_service(
        &values,
        InMemoryBackend::new()
            .with_clock(clock.clone())
            .with_lockout_policy(values.lockout_policy(LockoutPolicy::default())),
        Arc::new(clock),
    );

    assert_eq!(service.security_profile(), Some(SecurityProfile::Strict));
}
