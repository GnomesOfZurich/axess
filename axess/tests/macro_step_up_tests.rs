//! `require_authz!` over a policy that requires a fresh, user-verified,
//! device-bound passkey: it lets that session through, and answers every
//! other one with the step-up the policy's annotation names.

#![cfg(all(feature = "memory", feature = "authz", feature = "testing"))]

use axess::testing::AuthSessionTestExt;
use std::sync::Arc;

use axess::authz::{
    AssuranceContextProvider, AuthzGates, PolicyStore, RequestEntityProvider,
    merge_assurance_schema,
};
use axess::{MemorySessionStore, ReadOnlySession, SessionOnly, Sessions, Stacked};
use axess_core::authn::assurance::FactorAssurance;
use axess_core::authn::factor::FactorKind;
use axess_core::authz::ProviderError;
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
    routing::{get, post},
};
use cedar_policy::{Entities, EntityUid};
use tower::ServiceExt;

/// `routes` inside `sessions`, with CSRF opted out by name, served for a
/// test.
fn serve_session_only<St>(
    routes: axum::Router<axess::Stacked<axess::SessionOnly>>,
    sessions: axess::Sessions<St>,
) -> axum::Router
where
    St: axess::SessionStore + Clone + Send + Sync + 'static,
    St::Error: Send + Sync + 'static,
{
    let stack = axess::AuthStack::new((), axess::testing::test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions, axess::SessionPrincipals::session())
        .expect("the test's session settings stand");
    stack
        .edge(routes)
        .serve()
        .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)))
}

const RULE: &str = r#"
@step_up("passkey")
permit (principal, action == App::Action::"ApprovePayment", resource)
when {
    context.assurance has fido2 &&
    context.assurance.fido2.user_verified &&
    context.assurance.fido2.credential == "device_bound" &&
    context.assurance.fido2.age_seconds <= 300
};
"#;

fn schema() -> String {
    let mut schema = serde_json::json!({
        "App": {
            "entityTypes": { "User": {}, "Payment": {} },
            "actions": {
                "ApprovePayment": {
                    "appliesTo": {
                        "principalTypes": ["User"],
                        "resourceTypes": ["Payment"],
                        "context": {
                            "type": "Record",
                            "attributes": { "assurance": { "type": "AxessAssurance" } }
                        }
                    }
                }
            }
        }
    });
    merge_assurance_schema(&mut schema, "App").unwrap();
    schema.to_string()
}

fn session_validator(clock: &axess::testing::MockClock) -> axess::authn::SessionValidator {
    axess::authn::AuthnService::builder(
        axess::testing::MockIdentityStore::new().with_clock(clock.clone()),
        axess::testing::MockFactorStore::new(),
    )
    .with_clock(clock.clone())
    .build()
    .session_validator()
}

struct NoEntities;

impl RequestEntityProvider for NoEntities {
    fn entities_for<'a>(
        &'a self,
        session: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        let _ = (session, principal, resource, action);
        Box::pin(async { Ok(Entities::empty()) })
    }
}

/// A login that verifies one factor with `proof`'s properties, `age`
/// seconds ago.
async fn log_in(session: axess::AuthSession, proof: FactorAssurance) -> StatusCode {
    session
        .begin_authenticating(
            axess::testing::user("acme-approver"),
            axess::testing::tenant("acme"),
            Arc::from("one-factor"),
            vec![proof.kind.clone()],
        )
        .await;
    session.advance_factor_with(proof).await;
    StatusCode::NO_CONTENT
}

fn ago(seconds: i64) -> axess::Timestamp {
    use axess::testing::Shift as _;
    axess::testing::MockClock::reference_time().minus(axess::SignedDuration::seconds(seconds))
}

fn app() -> Router {
    let clock = axess::testing::MockClock::at_reference();
    let store = Arc::new(PolicyStore::from_text(RULE, &schema()).expect("policies"));
    // The rule reads `context.assurance`, so the gates are given the
    // provider that supplies it.
    let gates = AuthzGates::new(
        store,
        Arc::new(NoEntities),
        Some(Arc::new(AssuranceContextProvider::new(Arc::new(
            clock.clone(),
        )))),
        session_validator(&clock),
        "App",
    )
    .expect("the provider is given");
    let routes: Router<Stacked<SessionOnly>> = Router::new()
        .route(
            "/login/passkey",
            post(|s: axess::AuthSession| {
                log_in(s, FactorAssurance::fido2(true, false, false, None, ago(10)))
            }),
        )
        .route(
            "/login/old-passkey",
            post(|s: axess::AuthSession| {
                log_in(
                    s,
                    FactorAssurance::fido2(true, false, false, None, ago(600)),
                )
            }),
        )
        .route(
            "/login/synced-passkey",
            post(|s: axess::AuthSession| {
                log_in(s, FactorAssurance::fido2(true, true, true, None, ago(10)))
            }),
        )
        .route(
            "/login/password",
            post(|s: axess::AuthSession| {
                log_in(s, FactorAssurance::for_kind(FactorKind::Password, ago(10)))
            }),
        );
    let routes = axess::route_gate!(routes, "/payments/{id}/approve",
        get(|| async { "approved" }) => require_authz!(gates, "ApprovePayment", "Payment:{id}"),
    );
    serve_session_only(
        routes,
        Sessions::without_registry_insecure(
            MemorySessionStore::new().with_clock(std::sync::Arc::new(clock.clone())),
            axess::testing::test_signing_key(42),
            axess::session::UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_ttl(std::time::Duration::from_secs(3600))
        .with_secure(false),
    )
}

/// Log in through `login`, then approve; the status and the body.
async fn approve_after(login: &str) -> (StatusCode, serde_json::Value) {
    let app = app();
    let logged_in = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(login)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logged_in.status(), StatusCode::NO_CONTENT, "login fixture");
    let cookie = logged_in.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let response = app
        .oneshot(
            Request::get("/payments/p1/approve")
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test]
async fn a_fresh_device_bound_passkey_passes_the_gate() {
    assert_eq!(approve_after("/login/passkey").await.0, StatusCode::OK);
}

#[tokio::test]
async fn every_other_session_is_told_which_step_up_it_needs() {
    for login in [
        "/login/password",
        "/login/old-passkey",
        "/login/synced-passkey",
    ] {
        assert_eq!(
            approve_after(login).await,
            (
                StatusCode::FORBIDDEN,
                serde_json::json!({ "error": "step_up_required", "step_up": "passkey" })
            ),
            "{login}"
        );
    }
}
