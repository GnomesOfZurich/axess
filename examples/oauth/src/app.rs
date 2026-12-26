//! The application: provider setup, the router, and its handlers.
//!
//! Everything a request touches is built in [`build`]; `main.rs` only reads
//! the environment, binds a port and serves what comes back.

use crate::identities::MemoryFederatedIdentities;
use crate::provisioning::{
    EmailVerification, Provisioner, Provisioning, Resolution, ResolveError, TenantPolicy,
};
use crate::refresh_tokens::{RefreshGrant, RefreshTokens};
use axess::authn::{
    AuthnService, EntityState, IdentityLookup, LockoutPolicy, RequestAudit, RequestAuthnService,
    Tenant, TenantId, UserId, ZeroizedString,
};
use axess::client_address::TrustedProxies;
use axess::federation::oauth::OAuthCallbackRoute;
use axess::federation::oauth::{
    Algorithm, BackChannelLogoutHandler, ClientAssertionSigner, DpopKey, EgressPolicy, JwsPolicy,
    OAuthError, OAuthLoginOptions, OAuthProviderConfig,
};
use axess::profile::SecurityProfile;
use axess::testing::{MockFactorStore, MockIdentityStore};
use axess::{
    AuthSession, AuthStack, Clock, Edge, MemorySessionRegistry, MemorySessionStore, SecureRng,
    Served, SessionKey, SessionOnly, SessionRegistry, SessionRegistryAdapter, SessionStore,
    Sessionless, SignedDuration, SigningKey, Stacked, SystemClock, SystemRng,
};
use axum::{
    Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// The authentication service the example runs.
pub type Service = AuthnService<MockIdentityStore, MockFactorStore>;

/// Session key for the provider the signed-in user came from.
const SESSION_PROVIDER: &str = "example.provider";
/// Session key for the ID token, kept for RP-initiated logout.
const SESSION_ID_TOKEN_HINT: &str = "example.id_token_hint";
/// Session keys for what a refresh needs beside the refresh token: the
/// subject the login recorded and the nonce of the login's ID token. The
/// refresh token itself, and the DPoP key the tokens are bound to, are kept
/// in [`RefreshTokens`], keyed by the session: see that module for why the
/// session is the wrong place for them.
const SESSION_SUBJECT: &str = "example.subject";
const SESSION_NONCE: &str = "example.nonce";

/// How the application authenticates to the IdP's token endpoint.
#[derive(Clone)]
pub enum ClientAuth {
    /// The client secret registered at the IdP (`client_secret_basic`).
    Secret(String),
    /// `private_key_jwt` (RFC 7523): an assertion signed with this key
    /// replaces the secret, and no request carries one.
    PrivateKeyJwt {
        /// The private key, PEM (PKCS#1 or PKCS#8).
        pem: String,
        /// The signing algorithm, as the IdP has the matching public key
        /// registered for it (`RS256`, `ES256`, ...).
        algorithm: Algorithm,
        /// The `kid` to put in the assertion's header, when the IdP's copy of
        /// the key has one.
        key_id: Option<String>,
    },
}

impl std::fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Secret(_) => f.write_str("ClientAuth::Secret(<redacted>)"),
            Self::PrivateKeyJwt {
                algorithm, key_id, ..
            } => f
                .debug_struct("ClientAuth::PrivateKeyJwt")
                .field("algorithm", algorithm)
                .field("key_id", key_id)
                .field("pem", &"<redacted>")
                .finish(),
        }
    }
}

/// The ID-token policy from `OAUTH_ID_TOKEN_ALGS`, comma-separated JOSE
/// names: `RS256` alone when it is unset or blank, the algorithm OpenID
/// Connect registers by default, so a provider that advertises other
/// algorithms is not trusted to choose.
///
/// # Errors
///
/// A name that is not an asymmetric signature algorithm the provider verifies
/// (`HS256`, `none`, `ES512`, a misspelling): the start stops instead of
/// dropping it.
pub fn id_token_policy_from_setting(value: Option<&str>) -> Result<JwsPolicy, String> {
    let algorithms = value
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| {
            a.parse::<Algorithm>().map_err(|_| {
                format!(
                    "OAUTH_ID_TOKEN_ALGS: `{a}` is not an asymmetric signature algorithm \
                     the provider verifies"
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let algorithms = if algorithms.is_empty() {
        vec![Algorithm::RS256]
    } else {
        algorithms
    };
    JwsPolicy::new(algorithms).map_err(|e| format!("OAUTH_ID_TOKEN_ALGS: {e}"))
}

/// One identity-provider registration, in one place.
///
/// Both the authentication service and the back-channel logout handler need a
/// provider of their own (the service owns the one it is given), so each is
/// built by calling [`discover`](Self::discover) here. Changing how providers
/// are registered, or from where, is a change to this type and nowhere else.
#[derive(Clone, Debug)]
pub struct ProviderSettings {
    /// The registration name; it appears in the login and callback routes.
    pub name: String,
    /// The issuer URL whose `/.well-known/openid-configuration` is fetched.
    pub issuer: String,
    /// The OAuth client id registered at the IdP.
    pub client_id: String,
    /// How the client authenticates at the token endpoint.
    pub client_auth: ClientAuth,
    /// Where the IdP sends the browser after its own logout. It is forwarded
    /// only because it is on the provider's allowlist, and it must be
    /// registered at the IdP as well.
    pub post_logout_redirect: String,
    /// The origin the application is served from, e.g. `http://localhost:3000`.
    pub base_url: String,
    /// The signature algorithms the provider's tokens may use, as registered
    /// (`id_token_signed_response_alg`): `RS256` alone is the OpenID Connect
    /// default. `main.rs` fills it from [`id_token_policy_from_setting`].
    pub id_token_policy: JwsPolicy,
}

impl ProviderSettings {
    /// The callback URL registered at the IdP for this provider.
    pub fn redirect_uri(&self) -> String {
        format!("{}/auth/callback/{}", self.base_url, self.name)
    }

    /// Discover the provider's endpoints and keys and build its registration.
    pub async fn discover(
        &self,
    ) -> Result<OAuthProviderConfig, axess::federation::oauth::OAuthError> {
        self.discover_on(Arc::new(SystemClock)).await
    }

    /// [`discover`](Self::discover), checking token times on `clock`.
    pub async fn discover_on(
        &self,
        clock: Arc<dyn Clock>,
    ) -> Result<OAuthProviderConfig, axess::federation::oauth::OAuthError> {
        // The walkthrough runs against an identity provider on loopback over
        // plain HTTP, which the default policy refuses; this is the named
        // opt-in for local development. Everything else stays screened.
        let policy = EgressPolicy::screened_allowing_loopback_http();
        let config = match &self.client_auth {
            ClientAuth::Secret(secret) => {
                OAuthProviderConfig::discover_screened(
                    &self.name,
                    &self.issuer,
                    &self.client_id,
                    secret,
                    &self.redirect_uri(),
                    policy,
                )
                .await?
            }
            ClientAuth::PrivateKeyJwt {
                pem,
                algorithm,
                key_id,
            } => {
                let mut signer = ClientAssertionSigner::from_pem(&self.client_id, pem, *algorithm)?;
                if let Some(kid) = key_id {
                    signer = signer.with_key_id(kid);
                }
                OAuthProviderConfig::discover_screened_with_private_key_jwt(
                    &self.name,
                    &self.issuer,
                    signer,
                    &self.redirect_uri(),
                    policy,
                )
                .await?
            }
        }
        // Without this list the redirect handed to the IdP's logout endpoint
        // is dropped: only an exact match is forwarded.
        .with_allowed_post_logout_redirect_uris([self.post_logout_redirect.as_str()])
        .with_clock(clock);
        config.with_id_token_policy(self.id_token_policy).build()
    }
}

/// What [`build`] needs.
#[derive(Clone, Debug)]
pub struct Config {
    /// The identity providers a user can sign in with.
    pub providers: Vec<ProviderSettings>,
    /// Whether the tenant creates users on first login.
    pub provisioning: Provisioning,
    /// Whether a user is created only for an e-mail address the provider
    /// verified ([`EmailVerification::Required`], the default).
    pub email_verification: EmailVerification,
    /// Send the session cookie with `Secure`. Off only for a browser that
    /// refuses `Secure` cookies over plain HTTP on localhost.
    pub secure_cookies: bool,
}

/// The built application and the handles a caller may want to inspect.
pub struct App {
    /// The stack: the application's state and the edge it is served
    /// through.
    stack: AuthStack<AppState>,
    /// The routes, with the sessions on: what [`served`](Self::served)
    /// serves through the edge.
    routes: Router<Stacked<Sessionless, AppState>>,
    /// The authentication service.
    pub authn: Arc<Service>,
    /// The identity store the users are created in.
    pub identity: MockIdentityStore,
    /// The federated-identity table.
    pub identities: Arc<MemoryFederatedIdentities>,
    /// The tenant the users live in.
    pub tenant: TenantId,
    /// Finds or creates the users; also how an administrator links an identity
    /// beforehand for a tenant that creates no one on first login.
    pub provisioner: Arc<Provisioner<MockIdentityStore, MemoryFederatedIdentities>>,
    /// What [`refresh_token_sweep`](Self::refresh_token_sweep) reads: the
    /// refresh tokens, the session store, the registry and the clock.
    sweep: RefreshTokenSweep,
}

impl App {
    /// The sweep that ends the refresh token of every session that has
    /// ended: `main.rs` runs it on a timer beside the server.
    pub fn refresh_token_sweep(&self) -> RefreshTokenSweep {
        self.sweep.clone()
    }

    /// The routes served through the stack's edge: what `main.rs` hands
    /// `axum::serve`.
    pub fn served(self) -> Served<std::net::SocketAddr> {
        self.stack.edge(self.routes).serve()
    }

    /// The served routes for a test, each request from the loopback peer
    /// unless it carries a connect info of its own.
    pub fn test_router(&self) -> Router {
        self.stack
            .edge(self.routes.clone())
            .serve()
            .into_test_router(std::net::SocketAddr::from(([127, 0, 0, 1], 40_000)))
    }
}

/// The application's state, which the handlers read with `axess::App`.
#[derive(Clone)]
struct AppState {
    authn: Arc<Service>,
    identity: MockIdentityStore,
    provisioner: Arc<Provisioner<MockIdentityStore, MemoryFederatedIdentities>>,
    tenant: TenantId,
    providers: Arc<Vec<ProviderSettings>>,
    refresh_tokens: Arc<RefreshTokens>,
    clock: Arc<dyn Clock>,
}

/// Why [`build`] failed.
#[derive(Debug)]
pub enum BuildError {
    /// A provider could not be discovered.
    Provider(String, axess::federation::oauth::OAuthError),
    /// The tenant record or the logout handler could not be set up.
    Setup(String),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Provider(name, e) => write!(f, "provider {name}: {e}"),
            Self::Setup(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for BuildError {}

/// Build the application: providers, tenant, stores, session layer, routes.
pub async fn build(config: Config) -> Result<App, BuildError> {
    build_on(config, Arc::new(SystemClock)).await
}

/// [`build`], with every time-bound part of the application on `clock`: the
/// service, the providers, the session layer and its stores. A test passes a
/// mock set to the instant its tokens are signed at.
pub async fn build_on(config: Config, clock: Arc<dyn Clock>) -> Result<App, BuildError> {
    let rng: Arc<dyn SecureRng> = Arc::new(SystemRng);
    // The strict profile: the values a deployment that holds money or
    // regulated data runs with, for the service, the store's lockout policy
    // and the sessions. The README says why.
    let strict = SecurityProfile::Strict.values();

    // The tenant the federated users belong to. A real application reads it
    // from its tenant table; the in-memory store is seeded here.
    let tenant_id = TenantId::new(&rng);
    let tenant = Tenant::new(
        tenant_id.to_string(),
        "example",
        "Example tenant",
        EntityState::Active,
        UserId::system(),
        clock.now(),
    )
    .map_err(BuildError::Setup)?;
    // The store's lockout policy is the profile's, so the service built
    // under the profile serves it as it stands.
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_lockout_policy(strict.lockout_policy(LockoutPolicy::default()))
        .with_tenant(tenant);
    let registry = MemorySessionRegistry::new().with_clock(clock.clone());

    // Under the profile: its Argon2id cost, reset lifetimes and recency
    // checks, applied first so the settings after them stay as written; the
    // service refuses to build with one looser than the profile's.
    let mut builder = strict
        .authn_service_builder(AuthnService::builder(
            identity.clone(),
            MockFactorStore::new(),
        ))
        .with_clock(clock.clone())
        .with_registry(registry.clone());
    for settings in &config.providers {
        let provider = settings
            .discover_on(clock.clone())
            .await
            .map_err(|e| BuildError::Provider(settings.name.clone(), e))?;
        builder = builder.with_oauth_provider(provider);
    }
    let authn = Arc::new(builder.build());

    // IdP-initiated logout: the IdP POSTs a signed logout token here and the
    // sessions it names end. The handler shares the service's providers, its
    // `sid` map, which every login fills, and its registry, which the session
    // layer consults.
    let backchannel = BackChannelLogoutHandler::for_live_providers(
        authn.live_oauth_providers(),
        Arc::new(SessionRegistryAdapter(registry.clone())),
        authn.sid_map(),
        clock.clone(),
    )
    .with_audit(authn.backchannel_logout_audit());

    let identities = Arc::new(MemoryFederatedIdentities::new());
    let provisioner = Arc::new(Provisioner::new(
        identity.clone(),
        identities.clone(),
        TenantPolicy {
            tenant: tenant_id,
            provisioning: config.provisioning,
            email_verification: config.email_verification,
        },
        clock.clone(),
        rng,
    ));

    // Generate a fresh random key; sessions reset on restart (OK for dev).
    // In production, load a persistent key from a secret store.
    let mut key = [0u8; 32];
    SystemRng.fill_bytes(&mut key);
    let signing_key = SigningKey::try_from(key)
        .map_err(|e| BuildError::Setup(format!("session signing key: {e}")))?;
    // The sessions are built from the service: a session its registry no
    // longer holds (back-channel logout, a forced logout) is refused on its
    // next request, and the service's sink writes the audit row of each
    // session they end that way or at the age cap.
    let session_store = MemorySessionStore::new().with_clock(clock.clone());
    let sessions = authn
        .sessions(session_store.clone(), signing_key)
        .map_err(|e| BuildError::Setup(e.to_string()))?
        // The profile's lifetimes: 15 minutes idle and 8 hours from the
        // login, where the library's defaults are 24 hours and 7 days.
        .with_config(strict.session_config_builder().build())
        .with_secure(config.secure_cookies);

    // The application's own origin: what a browser sends as `Origin` from this
    // application's pages. Every provider is served from the same one.
    let origin: Arc<str> = config
        .providers
        .first()
        .map(|p| p.base_url.trim_end_matches('/').to_string())
        .ok_or_else(|| BuildError::Setup("no provider configured".into()))?
        .into();
    let refresh_tokens = Arc::new(RefreshTokens::new());
    let sweep = RefreshTokenSweep {
        authn: authn.clone(),
        tokens: refresh_tokens.clone(),
        sessions: session_store,
        registry,
        clock: clock.clone(),
    };
    let state = AppState {
        authn: authn.clone(),
        identity: identity.clone(),
        provisioner: provisioner.clone(),
        tenant: tenant_id,
        providers: Arc::new(config.providers),
        refresh_tokens,
        clock: clock.clone(),
    };

    // The back-channel logout reads no session: the IdP calls it, with a
    // signed logout token, so it stands outside the sessions.
    let logout_routes = Router::new()
        .route(
            "/auth/backchannel-logout",
            post(BackChannelLogoutHandler::handle_backchannel_logout),
        )
        .with_state(backchannel);
    // Logout and refresh are the application's own state-changing forms. The
    // callback and the back-channel logout are not: the IdP calls those, and
    // they carry their own proof (`state`, a signed logout token).
    let own_forms = Router::new()
        .route("/auth/logout", post(logout))
        .route("/auth/refresh", post(refresh))
        .route_layer(axum::middleware::from_fn_with_state(
            origin,
            same_origin_only,
        ));
    let session_routes: Router<Stacked<SessionOnly, AppState>> = Router::new()
        .route("/", get(home))
        .route("/auth/login/{provider}", get(login))
        .route("/auth/callback/{provider}", get(callback))
        .route("/profile", get(profile))
        .merge(own_forms);

    // The edge resolves the client address once, outside everything that
    // reads one. `loopback_only` suits a dev server bound to 127.0.0.1; name
    // the proxy's ranges in a real deployment.
    let stack = AuthStack::new(state, Edge::new(TrustedProxies::loopback_only()));
    // The pages render no form a CSRF token could go in, and the two forms
    // they post are held to the application's own origin instead
    // (`same_origin_only`): the routes say so by name.
    let routes = stack
        .session_without_csrf(session_routes)
        .sessions(sessions, axess::SessionPrincipals::session())
        .map_err(|e| BuildError::Setup(e.to_string()))?
        .merge(logout_routes);

    Ok(App {
        stack,
        routes,
        authn,
        identity,
        identities,
        tenant: tenant_id,
        provisioner,
        sweep,
    })
}

/// Whether the `Origin` (or, without one, `Sec-Fetch-Site`) names the app.
fn origin_allowed(headers: &axum::http::HeaderMap, app_origin: &str) -> bool {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    match (header("origin"), header("sec-fetch-site")) {
        (Some(origin), _) => origin == app_origin,
        (None, Some(site)) => site == "same-origin",
        (None, None) => false,
    }
}

/// Refuse a state-changing request that does not come from the application's
/// own origin. A browser sends `Origin` with every `POST`; `Sec-Fetch-Site`
/// is the fallback for one that omits it. A request with neither is not a
/// browser form and is refused too.
///
/// The session cookie is `SameSite=Lax`, which already keeps it off a
/// cross-site `POST`; this check is what keeps logout and refresh from being
/// forgeable if the cookie is ever sent cross-site (`SameSite=None`) or a
/// sibling subdomain is not trusted. It is a stand-in for a CSRF token:
/// `axess::csrf` provides the signed double-submit layer for an application
/// that renders forms it can put one in.
async fn same_origin_only(
    State(app_origin): State<Arc<str>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if !origin_allowed(req.headers(), &app_origin) {
        return page(
            StatusCode::FORBIDDEN,
            "Refused",
            "The request did not come from this application.",
        );
    }
    next.run(req).await
}

async fn home(axess::App(state): axess::App<AppState>) -> Html<String> {
    let links: String = state
        .providers
        .iter()
        .map(|p| {
            format!(
                "<p><a href=\"/auth/login/{name}\">Sign in with {name}</a></p>",
                name = html_escape(&p.name)
            )
        })
        .collect();
    Html(format!(
        r#"<!doctype html>
<html><head><title>OAuth Example</title></head><body>
<h1>Axess OAuth Example</h1>
{links}
<p><a href="/profile">View Profile</a> (requires login)</p>
</body></html>"#
    ))
}

/// Start the login: the browser goes to the IdP. The login is begun for the
/// example's tenant, so completion refuses a user from any other.
async fn login(
    axess::App(state): axess::App<AppState>,
    Path(provider): Path<String>,
    session: AuthSession,
) -> Response {
    match state
        .authn
        .begin_oauth_login_in_tenant(
            &provider,
            &OAuthLoginOptions::default(),
            &state.tenant,
            &session,
        )
        .await
    {
        Ok((auth_url, _)) => Redirect::temporary(auth_url.as_str()).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "begin_oauth_login failed");
            page(
                StatusCode::BAD_REQUEST,
                "Error",
                "Could not start the login.",
            )
        }
    }
}

/// The IdP's answer. `iss` is the RFC 9207 issuer parameter, compared with the
/// issuer the login began with.
#[derive(Deserialize)]
struct CallbackParams {
    code: String,
    state: String,
    iss: Option<String>,
}

/// Finish the login in three steps, each of which can refuse:
///
/// 1. `finish_oauth_login` checks the callback and the ID token and
///    returns the claims, and binds them to this session (the claim lock).
///    The provider in the callback's path must be the one the login began
///    with: each provider has its own redirect URI, so an answer that comes
///    back on another one is a mix-up and the library refuses it before any
///    code is redeemed. The userinfo endpoint, if there is one, is asked for
///    the same subject.
/// 2. [`Provisioner::resolve`] turns the claims into a local user: the one the
///    `(issuer, subject)` pair is linked to, or a new one if the tenant's
///    policy allows it.
/// 3. `complete_oauth_login` verifies the claim lock for that user and claims,
///    then makes the session authenticated. Claims that are not the ones step
///    1 returned for this session do not complete.
// ANCHOR: callback
async fn callback(
    axess::App(state): axess::App<AppState>,
    Path(provider): Path<String>,
    Query(params): Query<CallbackParams>,
    session: AuthSession,
    audit: RequestAudit,
) -> Response {
    let authn = state.authn.with_audit_context(audit);
    let claims = match authn
        .finish_oauth_login(
            OAuthCallbackRoute::global(&provider),
            &params.code,
            &params.state,
            params.iss.as_deref(),
            &session,
        )
        .await
    {
        Ok(claims) => claims,
        Err(e) => {
            tracing::error!(error = %e, "finish_oauth_login failed");
            return page(
                StatusCode::BAD_REQUEST,
                "Login failed",
                "The provider's answer could not be accepted.",
            );
        }
    };

    // The provider's userinfo endpoint, when it has one, must describe the
    // subject the ID token named (OIDC Core 5.3.2). A response about someone
    // else refuses the login; any other failure (no endpoint, a scope the
    // token lacks) leaves the ID token's claims, which the login rests on.
    // Tokens bound to a DPoP key travel with a proof signed by it.
    // The helpers are called on a scope, which says whose provider the name
    // is: this example registers its providers globally.
    if let Some(access_token) = &claims.access_token {
        match authn
            .oauth_global()
            .fetch_userinfo(
                &claims.provider,
                access_token,
                &claims.subject,
                claims.dpop_key.as_deref(),
            )
            .await
        {
            Ok(_) => {}
            Err(OAuthError::SubjectMismatch) => {
                tracing::error!("userinfo described another subject than the ID token");
                return page(
                    StatusCode::BAD_REQUEST,
                    "Login failed",
                    "The provider's answer could not be accepted.",
                );
            }
            Err(e) => tracing::debug!(error = %e, "userinfo not used"),
        }
    }

    let resolution = match state.provisioner.resolve(&claims).await {
        Ok(r) => r,
        Err(ResolveError::NotProvisioned | ResolveError::UnverifiedEmail) => {
            return page(
                StatusCode::FORBIDDEN,
                "No account",
                "This identity has no account here and the tenant does not create one.",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "could not resolve a local user");
            return page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Login failed",
                "No local user could be found for this identity.",
            );
        }
    };
    let user = resolution.user();

    if let Err(e) = authn.complete_oauth_login(user, &claims, &session).await {
        tracing::error!(error = %e, "complete_oauth_login failed");
        return page(
            StatusCode::FORBIDDEN,
            "Login failed",
            "The login could not be completed.",
        );
    }
    tracing::info!(
        user_id = %user.id,
        created = resolution.created(),
        "signed in through {}",
        claims.provider
    );

    // Becoming authenticated cleared the session's custom data; keep what
    // logout needs. The ID token is the `id_token_hint` of RP-initiated logout.
    keep_for_logout(
        &session,
        SESSION_PROVIDER,
        serde_json::Value::String(claims.provider.to_string()),
    )
    .await;
    if let Some(hint) = &claims.id_token_hint {
        keep_for_logout(
            &session,
            SESSION_ID_TOKEN_HINT,
            serde_json::Value::String(String::from(&**hint)),
        )
        .await;
    }
    if let Some(refresh) = &claims.refresh_token {
        state.refresh_tokens.insert(
            session.session_key().await,
            RefreshGrant {
                provider: claims.provider.to_string(),
                token: String::from(&**refresh).into(),
                dpop_key: claims.dpop_key.clone(),
            },
            state.clock.now(),
        );
        keep_for_logout(
            &session,
            SESSION_SUBJECT,
            serde_json::Value::String(claims.subject.clone()),
        )
        .await;
        if let Some(nonce) = claims.additional_claims.get("nonce") {
            keep_for_logout(&session, SESSION_NONCE, nonce.clone()).await;
        }
    }
    let landing = match resolution {
        Resolution::Created(_) => "/profile?welcome=1",
        Resolution::Found(_) => "/profile",
    };
    Redirect::to(landing).into_response()
}

/// Keep `value` under `key` for the logout. The session refuses a value it
/// has no room for beside the rest, an ID token of unusual size say: the
/// login stands, and the logout goes without it.
async fn keep_for_logout(session: &AuthSession, key: &str, value: serde_json::Value) {
    if !session.set_custom(key, value).await {
        tracing::warn!(key, "the session has no room for what the logout needs");
    }
}
// ANCHOR_END: callback

/// End the local session, then send the browser to the IdP's logout endpoint
/// so its session ends too (RP-initiated logout). The other direction, the IdP
/// telling us, is the back-channel route.
async fn logout(
    axess::App(state): axess::App<AppState>,
    session: AuthSession,
    audit: RequestAudit,
) -> Response {
    let provider = session
        .get_custom(SESSION_PROVIDER)
        .await
        .and_then(|v| v.as_str().map(str::to_owned));
    let hint = session
        .get_custom(SESSION_ID_TOKEN_HINT)
        .await
        .and_then(|v| v.as_str().map(str::to_owned));
    let authn = state.authn.with_audit_context(audit);
    // The logout URL comes from the registration the session logged in
    // through, so the scope is read before the session is cleared.
    let oauth = authn.oauth_for_session(&session).await;
    state.refresh_tokens.remove(&session.session_key().await);
    match authn.logout(&session).await {
        Ok(()) => {}
        // No store could be asked about the session, or the request did not
        // prove the key it is bound to, so it is still there: the person is
        // not told that they are signed out. An application in production keeps
        // the `UncheckedSession` the first error carries and gives it to
        // `end_unchecked_session` once the stores answer.
        Err(
            unended @ (axess::authn::AuthnError::SessionNotEnded(_)
            | axess::authn::AuthnError::BoundSessionNotEnded),
        ) => {
            return unended.into_response();
        }
        // The session is ended whatever the audit store did.
        Err(e) => tracing::error!(error = %e, "logout audit failed"),
    }
    // The IdP hands `state` back on the post-logout redirect. The landing
    // page is static and has nothing to protect, so it is not checked; an
    // application whose landing page acts on the redirect should keep it
    // (the session is gone by then, so in a cookie) and compare.
    let mut random = [0u8; 16];
    SystemRng.fill_bytes(&mut random);
    let logout_state: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let settings = provider
        .as_deref()
        .and_then(|name| state.providers.iter().find(|p| p.name == name));
    let redirect = match (provider.as_deref(), settings) {
        (Some(name), Some(settings)) => oauth
            .build_end_session_url(
                name,
                hint.as_deref(),
                Some(&settings.post_logout_redirect),
                Some(&logout_state),
            )
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "no logout URL for the provider");
                None
            }),
        _ => None,
    };
    match redirect {
        Some(url) => Redirect::to(url.as_str()).into_response(),
        None => Redirect::to("/").into_response(),
    }
}

/// Refresh on demand: exchange the session's refresh token at the IdP for
/// new tokens, keep the token the IdP rotated to, and ask the userinfo
/// endpoint, with the new access token, about the same subject. Tokens bound
/// to a DPoP key are refreshed with the key the login returned, kept beside
/// the token. A refresh response the library refuses (another issuer,
/// another subject, a nonce that does not match the login's) answers 502 and
/// leaves the session without a refresh token, since the IdP may have spent
/// the one that was sent; a userinfo answer for another subject answers 502
/// and ends the session.
// ANCHOR: refresh
async fn refresh(
    axess::App(state): axess::App<AppState>,
    session: AuthSession,
    audit: RequestAudit,
) -> Response {
    if session.authenticated_ids().await.is_none() {
        return Redirect::to("/").into_response();
    }
    let text = |key: &'static str| {
        let session = session.clone();
        async move {
            session
                .get_custom(key)
                .await
                .and_then(|v| v.as_str().map(str::to_owned))
        }
    };
    // Everything the exchange reads from the session is read here, before
    // the grant is taken: `start_exchange` takes it and hands it to a task
    // with nothing awaited in between, so a browser that gives up on the
    // request cannot drop the handler while it holds the grant.
    let (Some(provider), Some(subject), nonce) = (
        text(SESSION_PROVIDER).await,
        text(SESSION_SUBJECT).await,
        text(SESSION_NONCE).await,
    ) else {
        return page(
            StatusCode::CONFLICT,
            "No refresh token",
            "The provider issued no refresh token for this session.",
        );
    };
    let key = session.session_key().await;
    let authn = state.authn.with_audit_context(audit);
    let request = Exchange {
        authn: authn.clone(),
        session: session.clone(),
        provider: provider.clone(),
        subject: subject.clone(),
        nonce,
    };
    // Of two refreshes that arrive together exactly one gets the grant, so
    // the IdP never sees a refresh token twice (a rotating IdP treats that as
    // theft and revokes the whole family). The other answers 409 and the
    // browser may retry.
    let Some(Started { task, dpop_key }) = start_exchange(&state.refresh_tokens, key, request)
    else {
        return page(
            StatusCode::CONFLICT,
            "No refresh token",
            "No refresh token is available: none was issued, or a refresh is already under way.",
        );
    };
    let outcome = match task.await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "refresh_oauth_token failed");
            return page(
                StatusCode::BAD_GATEWAY,
                "Refresh failed",
                "The provider's answer could not be accepted.",
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "the refresh task did not finish");
            return page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Refresh failed",
                "The refresh could not be completed.",
            );
        }
    };
    let oauth = authn.oauth_for_session(&session).await;
    match oauth
        .fetch_userinfo(
            &provider,
            &outcome.access_token,
            &subject,
            dpop_key.as_deref(),
        )
        .await
    {
        Ok(_) => {}
        Err(OAuthError::SubjectMismatch) => {
            // The IdP now vouches for another subject under this session's
            // tokens: nothing from this refresh is kept, and the session ends.
            tracing::error!("userinfo described another subject after the refresh");
            state.refresh_tokens.remove(&key);
            // The new tokens are live at the IdP until it is told otherwise.
            // `revoke_oauth_token` posts to the discovery document's
            // revocation endpoint; a failure is logged and the logout goes on.
            for (token, hint) in [
                (&*outcome.refresh_token, "refresh_token"),
                (&*outcome.access_token, "access_token"),
            ] {
                if let Err(e) = oauth
                    .revoke_oauth_token(&provider, token, Some(hint), None)
                    .await
                {
                    tracing::warn!(error = %e, hint, "could not revoke the new token");
                }
            }
            if let Err(e) = authn.logout(&session).await {
                tracing::error!(error = %e, "logout audit failed");
            }
            return page(
                StatusCode::BAD_GATEWAY,
                "Refresh failed",
                "The provider's answer could not be accepted.",
            );
        }
        Err(e) => tracing::debug!(error = %e, "userinfo not used"),
    }
    page(StatusCode::OK, "Refreshed", "The tokens were refreshed.")
}

/// A refresh's exchange under way.
struct Started {
    /// The exchange and the write-back of its answer.
    task: JoinHandle<Result<Refreshed, OAuthError>>,
    /// The DPoP key the tokens are bound to, when they are.
    dpop_key: Option<Arc<DpopKey>>,
}

/// Take the session's grant and start its exchange. `None` when the session
/// holds no grant or a refresh already took it.
///
/// The grant is taken, not read, and handed to the task at once. This
/// function is not `async`, so nothing can be awaited in between: a handler
/// dropped there would drop the grant with it and leave the entry under way
/// for good. The exchange and the write-back of its answer run in the task,
/// which the handler awaits; a browser that gives up on the request drops
/// the handler, not the task, so the token the IdP rotated to is kept all
/// the same and the next refresh presents it.
fn start_exchange(
    tokens: &Arc<RefreshTokens>,
    key: SessionKey,
    request: Exchange,
) -> Option<Started> {
    let grant = tokens.take(&key)?;
    let dpop_key = grant.dpop_key.clone();
    let task = tokio::spawn(exchange(request, Arc::clone(tokens), key, grant));
    Some(Started { task, dpop_key })
}

/// What a refresh's exchange reads besides the grant: the request's
/// authentication handle, the session the registration is chosen by, and
/// what the refreshed ID token is held to.
struct Exchange {
    authn: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    session: AuthSession,
    provider: String,
    subject: String,
    nonce: Option<String>,
}

/// The tokens a refresh brought.
struct Refreshed {
    access_token: ZeroizedString,
    refresh_token: ZeroizedString,
}

/// Exchange `grant` at the IdP and write the answer back to `tokens`: the
/// rotated token in place of the one sent; the one sent, back, when the
/// library refused before sending anything; nothing, when the IdP was asked
/// and the answer refused, because the IdP may have spent the token.
async fn exchange(
    exchange: Exchange,
    tokens: Arc<RefreshTokens>,
    key: axess::SessionKey,
    grant: RefreshGrant,
) -> Result<Refreshed, OAuthError> {
    let Exchange {
        authn,
        session,
        provider,
        subject,
        nonce,
    } = exchange;
    // The registration this session logged in through: a tenant's provider
    // when the login used one, the global registration otherwise.
    let oauth = authn.oauth_for_session(&session).await;
    // The token as sent, to compare the entry with once the IdP has
    // answered; zeroized on drop, as the grant's own copy is.
    let sent = grant.token.clone();
    let answer = oauth
        .refresh_oauth_token(
            &provider,
            &sent,
            &subject,
            nonce.as_deref(),
            grant.dpop_key.as_deref(),
        )
        .await;
    match answer {
        Ok(outcome) => {
            let rotated = RefreshGrant {
                provider: grant.provider,
                token: outcome.refresh_token.clone(),
                dpop_key: grant.dpop_key,
            };
            if !tokens.replace_if(&key, &sent, rotated) {
                // The session ended while the IdP answered: the rotated token
                // belongs to no session, so the IdP is told to drop it.
                tracing::warn!("the session ended during its refresh; revoking the rotated token");
                if let Err(e) = oauth
                    .revoke_oauth_token(
                        &provider,
                        &outcome.refresh_token,
                        Some("refresh_token"),
                        None,
                    )
                    .await
                {
                    tracing::warn!(error = %e, "could not revoke the rotated token");
                }
            }
            Ok(Refreshed {
                access_token: outcome.access_token,
                refresh_token: outcome.refresh_token,
            })
        }
        Err(e) if sent_nothing(&e) => {
            tokens.replace_if(&key, &sent, grant);
            Err(e)
        }
        Err(e) => {
            tokens.remove_if(&key, &sent);
            Err(e)
        }
    }
}

/// Whether the library refused the refresh before sending it to the IdP, so
/// the token was not spent: the provider is not registered, or the tokens
/// are bound to a DPoP key the call was not given or whose curve the
/// provider's profile does not permit. Any other error may come after the
/// IdP rotated the token.
fn sent_nothing(error: &OAuthError) -> bool {
    matches!(
        error,
        OAuthError::UnknownProvider(_)
            | OAuthError::DpopKeyRequired
            | OAuthError::DpopKeyAlgorithm { .. }
    )
}
// ANCHOR_END: refresh

/// How long an entry of [`RefreshTokens`] waits before a sweep asks about
/// its session: the login that made it stores its session when its response
/// is written, a moment after the entry.
const SETTLED_AFTER: SignedDuration = SignedDuration::minutes(1);

/// Ends the refresh token of every session that has ended where no handler
/// saw it: at its idle timeout or its cap, which take it out of the session
/// store, or by a back-channel or forced logout, which take it out of the
/// registry while its row waits for a request that may never come. Its
/// entry is dropped and its token revoked at the IdP, so no live token
/// outlasts its session in memory.
#[derive(Clone)]
pub struct RefreshTokenSweep {
    authn: Arc<Service>,
    tokens: Arc<RefreshTokens>,
    sessions: MemorySessionStore,
    registry: MemorySessionRegistry,
    clock: Arc<dyn Clock>,
}

impl RefreshTokenSweep {
    /// Sweep once; how many sessions' entries were dropped.
    pub async fn sweep(&self) -> usize {
        let mut ended = 0;
        for key in self.tokens.settled(self.clock.now(), SETTLED_AFTER) {
            if !self.has_ended(&key).await {
                continue;
            }
            ended += 1;
            // `None` when a refresh holds the grant: its exchange finds no
            // entry to write back to and revokes the token it got.
            let Some(grant) = self.tokens.remove(&key) else {
                continue;
            };
            // The provider is the global registration the login used: this
            // example registers its providers globally. No client asked for
            // this, so the audit rows name none.
            if let Err(e) = self
                .authn
                .without_client()
                .oauth_global()
                .revoke_oauth_token(
                    &grant.provider,
                    &grant.token,
                    Some("refresh_token"),
                    grant.dpop_key.as_deref(),
                )
                .await
            {
                tracing::warn!(error = %e, "could not revoke an ended session's refresh token");
            }
        }
        ended
    }

    /// Whether the session under `key` has ended: the store no longer holds
    /// it, it is signed in no more, or the registry no longer holds it valid,
    /// which is what the session layer refuses it for on its next request.
    ///
    /// The in-memory store and registry cannot fail to answer. A pair that
    /// can keeps the entry on an error, and the next sweep asks again: an
    /// entry is dropped only for a session known to have ended.
    async fn has_ended(&self, key: &SessionKey) -> bool {
        let Ok(stored) = self.sessions.load(key).await;
        let Some(user) = stored
            .as_ref()
            .and_then(|data| data.auth_state.authenticated_user_id())
        else {
            return true;
        };
        let Ok(valid) = self.registry.is_valid(user, key).await;
        !valid
    }

    /// Sweep every `every`, for as long as the process runs.
    pub async fn run(self, every: Duration) {
        let mut tick = tokio::time::interval(every);
        loop {
            tick.tick().await;
            self.sweep().await;
        }
    }
}

/// Protected page. It reads the axess session (who is signed in, in which
/// tenant) and loads the user from the identity store; the IdP's claims are
/// gone by now and the page does not need them.
// ANCHOR: profile
async fn profile(
    axess::App(state): axess::App<AppState>,
    Query(q): Query<std::collections::HashMap<String, String>>,
    session: AuthSession,
) -> Response {
    let Some((user_id, tenant_id)) = session.authenticated_ids().await else {
        return Redirect::to("/").into_response();
    };
    let user = match state.identity.get_user(&user_id).await {
        Ok(Some(user)) => user,
        _ => return Redirect::to("/").into_response(),
    };
    let welcome = if q.contains_key("welcome") {
        "<p>Welcome: your account was created by this login.</p>"
    } else {
        ""
    };
    Html(format!(
        r#"<!doctype html>
<html><head><title>Profile</title></head><body>
<h1>Profile</h1>
{welcome}
<ul>
  <li><strong>User id:</strong> {user_id}</li>
  <li><strong>Tenant:</strong> {tenant_id}</li>
  <li><strong>Login identifier:</strong> {identifier}</li>
  <li><strong>Name:</strong> {name}</li>
</ul>
<form method="POST" action="/auth/logout"><button type="submit">Log out</button></form>
<a href="/">Home</a>
</body></html>"#,
        identifier = html_escape(&user.identifier),
        name = html_escape(&user.display_name),
    ))
    .into_response()
}
// ANCHOR_END: profile

fn page(status: StatusCode, title: &str, message: &str) -> Response {
    (
        status,
        Html(format!(
            "<!doctype html><html><head><title>{title}</title></head><body>\
             <h1>{title}</h1><p>{message}</p><a href=\"/\">Back</a></body></html>"
        )),
    )
        .into_response()
}

/// Escape text for interpolation into HTML. Everything the IdP returns
/// (names, e-mail addresses, error descriptions) is attacker-influenced and
/// goes through this before it reaches a page.
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}
