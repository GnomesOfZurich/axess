//! The application a user signs in to through an identity provider.

use std::sync::Arc;

use axess::authn::{
    AuditContext, AuthnService, IdentityLookup, RequestAudit, TenantId, User, UserId,
};
use axess::client_address::TrustedProxies;
use axess::federation::oauth::{
    MemoryTenantOAuthProviderStore, OAuthCallbackRoute, OAuthClaims, OAuthError, OAuthLoginOptions,
    OAuthProvider, OwnershipProofs, StoredTenantOAuthProviders, TokenEndpointProbe,
};
use axess::stack::{Level, SessionWritable};
use axess::testing::{MockIdentityStore, test_signing_key};
use axess::{
    App, AuthSession, AuthStack, Edge, InMemoryBackend, MemorySessionRegistry, MemorySessionStore,
    SessionOnly, SessionPrincipals, Stacked,
};
use axum::body::Body;
use axum::extract::Path;
use axum::http::{Request, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Router, routing::get};

use super::{CLIENT_ID, CLIENT_SECRET, Idp};
use crate::setup::sessions::{Authn, Browser, PROXY, backend};

/// Why a step that a block leaves out failed.
pub type Failure = Box<dyn std::error::Error>;

/// The tenants' providers, in memory.
pub type Tenants = StoredTenantOAuthProviders<MemoryTenantOAuthProviderStore>;

/// The state of the application.
#[derive(Clone)]
pub struct AppState {
    /// Its authentication service.
    pub authn: Arc<Authn>,
    /// Its accounts: `alice` of the tenant `acme`.
    pub accounts: InMemoryBackend,
    /// The registry of its sessions.
    pub registry: MemorySessionRegistry,
}

impl AppState {
    /// The application, whose users sign in through `provider`.
    pub fn with_provider(provider: impl OAuthProvider) -> Self {
        let (accounts, registry) = (backend(), MemorySessionRegistry::new());
        let authn = AuthnService::builder_from_backend(accounts.clone())
            .with_registry(registry.clone())
            .with_oauth_provider(provider)
            .build();
        Self {
            authn: Arc::new(authn),
            accounts,
            registry,
        }
    }

    /// The application, whose users sign in through their tenant's provider.
    pub fn with_tenants(tenants: Arc<Tenants>) -> Self {
        let (accounts, registry) = (backend(), MemorySessionRegistry::new());
        let authn = AuthnService::builder_from_backend(accounts.clone())
            .with_registry(registry.clone())
            .with_tenant_oauth_providers(tenants)
            .build();
        Self {
            authn: Arc::new(authn),
            accounts,
            registry,
        }
    }

    /// Signs `alice` in on `session` through `provider`, the
    /// tenant's when one is named, and hands back what the login returned.
    pub async fn sign_in(
        &self,
        idp: &Idp,
        provider: &str,
        tenant: Option<&TenantId>,
        session: &AuthSession,
    ) -> Result<OAuthClaims, Failure> {
        let audit = RequestAudit::for_test(AuditContext::default());
        let service = self.authn.with_audit_context(audit);
        let options = OAuthLoginOptions::default();
        let (url, route) = match tenant {
            Some(tenant) => {
                let begun = service
                    .begin_oauth_login_with_tenant_provider(provider, &options, tenant, session)
                    .await?;
                (begun.0, OAuthCallbackRoute::of_tenant(tenant, provider))
            }
            None => {
                let begun = service
                    .begin_oauth_login(provider, &options, session)
                    .await?;
                (begun.0, OAuthCallbackRoute::global(provider))
            }
        };
        let back = idp.sign_in(url.as_str())?;
        let claims = service
            .finish_oauth_login(route, &back.code, &back.state, Some(&back.iss), session)
            .await?;
        let user = linked_user(self, &claims).await.ok_or("no such user")?;
        service
            .complete_oauth_login(&user, &claims, session)
            .await?;
        Ok(claims)
    }
}

/// The account of the tenant `acme` linked to the identity of `claims`.
pub async fn linked_user(state: &AppState, claims: &OAuthClaims) -> Option<User> {
    let tenant = state.accounts.default_tenant().await.ok()?.id;
    linked_user_of(state, &tenant, claims).await
}

/// The account of `tenant` linked to the identity of `claims`: `alice`, for
/// the subject `idp-alice`.
pub async fn linked_user_of(
    state: &AppState,
    tenant: &TenantId,
    claims: &OAuthClaims,
) -> Option<User> {
    if claims.subject != "idp-alice" {
        return None;
    }
    state.accounts.find_user("alice", tenant).await.ok()?
}

/// The routes that begin a login, `/auth/login/{provider}` and
/// `/auth/login/{tenant}/{provider}`, and `/whoami`.
pub fn login_routes<L: Level + SessionWritable>() -> Router<Stacked<L, AppState>> {
    Router::new()
        .route("/auth/login/{provider}", get(begin))
        .route("/auth/login/{tenant}/{provider}", get(begin_for_tenant))
        .route("/whoami", get(whoami))
}

async fn begin(
    session: AuthSession,
    App(state): App<AppState>,
    Path(provider): Path<String>,
) -> Response {
    let options = OAuthLoginOptions::default();
    let begun = state
        .authn
        .begin_oauth_login(&provider, &options, &session)
        .await;
    to_idp(begun.map(|(url, _)| url.to_string()))
}

async fn begin_for_tenant(
    session: AuthSession,
    App(state): App<AppState>,
    Path((tenant, provider)): Path<(TenantId, String)>,
) -> Response {
    let options = OAuthLoginOptions::default();
    let begun = state
        .authn
        .begin_oauth_login_with_tenant_provider(&provider, &options, &tenant, &session)
        .await;
    to_idp(begun.map(|(url, _)| url.to_string()))
}

fn to_idp(begun: Result<String, OAuthError>) -> Response {
    match begun {
        Ok(url) => Redirect::to(&url).into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, error.to_string()).into_response(),
    }
}

async fn whoami(session: AuthSession, App(state): App<AppState>) -> String {
    let Some(id) = session.user_id().await else {
        return "guest".to_owned();
    };
    match state.accounts.get_user(&id).await {
        Ok(Some(user)) => user.identifier.to_string(),
        _ => "unknown".to_owned(),
    }
}

/// `routes` as a browser reaches them.
pub fn serve(
    routes: Router<Stacked<SessionOnly, AppState>>,
    state: AppState,
) -> Result<Browser, Failure> {
    let sessions = state
        .authn
        .sessions(MemorySessionStore::new(), test_signing_key(1))?;
    let stack = AuthStack::new(state, Edge::new(TrustedProxies::loopback_only()));
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions, SessionPrincipals::session())?;
    let app = stack.edge(routes).serve().into_test_router(PROXY);
    Ok(Browser::new(app))
}

/// Where the answer to `GET path` sends the browser.
pub async fn redirect(browser: &mut Browser, path: &str) -> Result<String, Failure> {
    let request = Request::get(path).body(Body::empty())?;
    let answer = browser.send(request).await?;
    let location = answer.headers().get(header::LOCATION);
    let location = location.ok_or_else(|| format!("no redirect: {answer:?}"))?;
    Ok(location.to_str()?.to_owned())
}

/// A login of `browser` through `provider`, the end of the paths
/// `/auth/login/..` and `/auth/callback/..`: where the callback sends the
/// browser.
pub async fn round_trip(
    browser: &mut Browser,
    idp: &Idp,
    provider: &str,
) -> Result<String, Failure> {
    let to_idp = redirect(browser, &format!("/auth/login/{provider}")).await?;
    let back = idp.sign_in(&to_idp)?;
    let query = format!("code={}&state={}&iss={}", back.code, back.state, back.iss);
    redirect(browser, &format!("/auth/callback/{provider}?{query}")).await
}

/// The tenants' providers with one of `tenant` over `idp`, whose client has
/// proven itself.
pub async fn tenants(idp: &Idp, tenant: TenantId) -> Result<Arc<Tenants>, OAuthError> {
    let ownership = OwnershipProofs::accept(TokenEndpointProbe::new());
    let store = MemoryTenantOAuthProviderStore::new();
    let tenants = Tenants::new_unencrypted(store, ownership).with_egress_policy(Idp::egress());
    tenants
        .upsert(idp.record(tenant, "sso", (CLIENT_ID, CLIENT_SECRET)))
        .await?;
    Ok(Arc::new(tenants))
}

/// The identity store of `accounts` with an operator of the platform in it,
/// and the operator's id.
pub async fn with_operator(
    accounts: &InMemoryBackend,
) -> Result<(MockIdentityStore, UserId), Failure> {
    let tenant = accounts.default_tenant().await?.id;
    let mut operator = accounts
        .find_user("alice", &tenant)
        .await?
        .ok_or("no such user")?;
    operator.id = UserId::try_new("3f0c9e4e-6f6a-4b5e-8f0e-5d3c2b1a0f9e")?;
    operator.tenant_id = TenantId::SYSTEM;
    let id = operator.id;
    let identity = accounts.identity_store().clone().with_user(operator);
    Ok((identity, id))
}
