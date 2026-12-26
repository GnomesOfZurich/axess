```
use axess_core::SessionRegistryAdapter;
use axess_core::federation::backchannel_logout::BackChannelLogoutHandler;
use axum::{Router, routing::post};
use std::sync::Arc;

# #[cfg(not(feature = "testing"))]
# fn main() {}
# #[cfg(feature = "testing")]
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess_core::authn::service::OAuthCallbackRoute;
# use axess_core::authn::{AuditContext, AuthnService, IdentityLookup, RequestAudit, factor::FederatedProvider};
# use axess_core::federation::oauth_tenant::LiveTenantOAuthProviders;
# use axess_core::{InMemoryBackend, MemorySessionRegistry};
# use axess_core::testing::{fixtures::provider_admin, test_session};
# use axess_factors::oauth::{MockOAuthProvider, OAuthError, OAuthLoginOptions};
# use axum::{body::Body, http::Request};
# use tower::ServiceExt;
# let clock = axess_clock::testing::MockClock::at_reference();
# let backend = InMemoryBackend::new()
#     .with_default_tenant("acme", "Acme Inc.")
#     .with_user_password("alice", "acme", "Sample2+");
# let (registry, tenants) = (MemorySessionRegistry::new(), Arc::new(LiveTenantOAuthProviders::new()));
# let authn = AuthnService::builder_from_backend(backend.clone())
#     .with_clock(clock.clone())
#     .with_registry(registry.clone())
#     .with_live_tenant_oauth_providers(tenants.clone())
#     .build();
let handler = BackChannelLogoutHandler::for_tenants(
    tenants,                                    // the source `authn` resolves them from
    Arc::new(SessionRegistryAdapter(registry)), // the registry of `authn`
    authn.sid_map(),
    Arc::new(clock.clone()),
)
.with_audit(authn.backchannel_logout_audit());
let app: Router = Router::new()
    .route(
        "/auth/backchannel-logout",
        post(BackChannelLogoutHandler::handle_backchannel_logout),
    )
    .with_state(handler);
# let acme = backend.default_tenant().await?.id;
# let alice = backend.find_user("alice", &acme).await?.ok_or("a user")?;
# let idp = || MockOAuthProvider::new("sso").with_clock(Arc::new(clock.clone()))
#     .with_user("idp-alice", "alice@example.com", vec![], vec![]);
# let service = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
# let kind = FederatedProvider::Custom("sso".into());
# let built = async { Ok::<_, OAuthError>(idp()) };
# service.reload_tenant_oauth_provider_as(&provider_admin(), &acme, "sso", kind, built).await?;
# let (session, options) = (test_session(), OAuthLoginOptions::default());
# let begun = service.begin_oauth_login_with_tenant_provider("sso", &options, &acme, &session);
# let (_, state) = begun.await?;
# let route = OAuthCallbackRoute::of_tenant(&acme, "sso");
# let claims = service.finish_oauth_login(route, "code", &state, None, &session).await?;
# service.complete_oauth_login(&alice, &claims, &session).await?;

// `alice` signed in through the provider of her tenant.
assert_eq!(service.active_sessions(&alice.id).await?.len(), 1);

// She signs out at that IdP, which posts a logout token.
let logout_token = idp().mock_logout_token(Some("idp-alice"), None);
let request = Request::post("/auth/backchannel-logout")
    .header("content-type", "application/x-www-form-urlencoded")
    .body(Body::from(format!("logout_token={logout_token}")))?;
assert!(app.oneshot(request).await?.status().is_success());
assert!(service.active_sessions(&alice.id).await?.is_empty());
# Ok(())
# }
```
