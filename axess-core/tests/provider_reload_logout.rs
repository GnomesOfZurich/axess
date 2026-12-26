//! A back-channel logout token is verified by the providers in force when it
//! arrives: one a reload installed ends its users' sessions, and one that was
//! removed or replaced does not.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test provider_reload_logout`

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;
use axess_core::authn::factor::FederatedProvider;
use axess_core::authn::service::AuthnService;
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::federation::backchannel_logout::{BackChannelLogoutHandler, LogoutParams};
use axess_core::session::store::{MemorySessionRegistry, SessionRegistryAdapter};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::oauth::MockOAuthProvider;
use axess_factors::oidc::logout_token::BACKCHANNEL_LOGOUT_EVENT;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use common::{test_tenant, uid};
use std::sync::Arc;

type Service = AuthnService<MockIdentityStore, MockFactorStore>;

const OLD: &str = "https://old-idp.example";
const NEW: &str = "https://new-idp.example";

fn provider(clock: &MockClock, name: &str, issuer: &str) -> MockOAuthProvider {
    MockOAuthProvider::new(name)
        .with_clock(Arc::new(clock.clone()))
        .with_issuer(issuer)
        .with_client_id("client")
}

fn service(clock: &MockClock) -> Service {
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock.clone())
        .with_oauth_provider(provider(clock, "corp", OLD))
        .build()
}

fn handler(clock: &MockClock, service: &Service) -> BackChannelLogoutHandler {
    BackChannelLogoutHandler::for_live_providers(
        service.live_oauth_providers(),
        Arc::new(SessionRegistryAdapter(
            MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())),
        )),
        service.sid_map(),
        Arc::new(clock.clone()),
    )
}

/// Post a logout token of `issuer` for a session nobody has: 200 when a
/// provider verified it, 400 when none did.
async fn post(handler: &BackChannelLogoutHandler, issuer: &str, jti: &str) -> StatusCode {
    let header = serde_json::json!({"alg": "none", "typ": "JWT"});
    let claims = serde_json::json!({
        "iss": issuer,
        "aud": "client",
        "iat": common::start().unix_seconds(),
        "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
        "sid": "idp-session",
        "jti": jti,
    });
    let logout_token = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string()),
    );
    BackChannelLogoutHandler::handle_backchannel_logout(
        State(handler.clone()),
        Form(LogoutParams { logout_token }),
    )
    .await
    .into_response()
    .status()
}

async fn reload(clock: &MockClock, service: &Service, name: &str, issuer: &str) {
    let candidate = provider(clock, name, issuer);
    service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .reload_oauth_provider_as(
            &uid("admin-1"),
            name,
            FederatedProvider::Custom(name.into()),
            async move { Ok::<_, std::convert::Infallible>(candidate) },
        )
        .await
        .expect("the reload is taken");
}

/// The provider moves to another issuer while the handler is mounted: the
/// new issuer's tokens are verified, and the old one's no longer are.
#[tokio::test]
async fn a_reloaded_providers_logout_tokens_are_verified() {
    let clock = common::test_clock();
    let service = service(&clock);
    let logout = handler(&clock, &service);
    assert_eq!(post(&logout, OLD, "1").await, StatusCode::OK);
    assert_eq!(post(&logout, NEW, "2").await, StatusCode::BAD_REQUEST);

    reload(&clock, &service, "corp", NEW).await;

    assert_eq!(post(&logout, NEW, "3").await, StatusCode::OK);
    assert_eq!(post(&logout, OLD, "4").await, StatusCode::BAD_REQUEST);
}

/// A provider added under a new name is found, and one taken out is not.
#[tokio::test]
async fn an_added_and_a_removed_provider_are_followed() {
    let clock = common::test_clock();
    let service = service(&clock);
    let logout = handler(&clock, &service);

    reload(&clock, &service, "partner", NEW).await;
    assert_eq!(post(&logout, NEW, "1").await, StatusCode::OK);
    assert_eq!(post(&logout, OLD, "2").await, StatusCode::OK);

    service
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
        .remove_oauth_provider_as(&uid("admin-1"), "partner")
        .await
        .expect("the removal is taken");
    assert_eq!(post(&logout, NEW, "3").await, StatusCode::BAD_REQUEST);
    assert_eq!(post(&logout, OLD, "4").await, StatusCode::OK);
}

/// What a handler logs of its providers names those in force.
#[test]
fn the_debug_form_names_the_providers_in_force() {
    let clock = common::test_clock();
    let service = service(&clock);
    let shown = format!("{:?}", service.live_oauth_providers());
    assert_eq!(shown, r#"LiveOAuthProviders { names: ["corp"] }"#);
}
