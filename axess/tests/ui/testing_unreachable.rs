// `axess::testing` is gated on the `testing` feature; this program is built
// against `axess` without it and must not compile. The test helpers of the
// stack are gated with it: the test edge, sessions, signing key and its
// seed, and CSRF configuration, the served router for a test, the CSRF
// presenter, and the audit record and the form token built without a
// request.
fn main() {
    let key = axess::testing::test_key;
    let edge = axess::testing::test_edge;
    let sessions = axess::testing::test_sessions;
    let signing_key = axess::testing::test_signing_key;
    let seed = axess::testing::TEST_SESSION_KEY_SEED;
    let csrf = axess::testing::test_csrf;
    let audit = axess::authn::RequestAudit::for_test;
    let token = axess::csrf::CsrfFormToken::for_test;
    let routes: axum::Router<axess::Stacked<axess::Guarded>> = axum::Router::new();
    let presented = axess::AuthStack::new(
        (),
        axess::Edge::new(axess::client_address::TrustedProxies::default()),
    )
    .guarded(routes)
    .csrf_with_test_presenter(axess::csrf::CsrfConfig::new([7u8; 32]));
    let served = axess::AuthStack::new(
        (),
        axess::Edge::new(axess::client_address::TrustedProxies::default()),
    )
    .edge(axum::Router::new())
    .serve();
    let router = served.into_test_router("127.0.0.1:1".parse().unwrap());
}
