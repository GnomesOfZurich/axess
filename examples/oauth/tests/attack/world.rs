//! A small application with two tenants, `acme` and `globex`, and a browser
//! that keeps its session cookie.
//!
//! The application makes the mistake the tenant check exists for: it finds
//! the local user by email alone, and that user is in `globex`. So a login
//! begun for `globex` signs `alice` in, and one begun for `acme` must be
//! refused (`begin_oauth_login_in_tenant`).

use axess::authn::{AuthnService, RequestAudit, RequestAuthnService, User};
use axess::federation::oauth::{OAuthCallbackRoute, OAuthClaims, OAuthLoginOptions};
use axess::testing::registry_double::RegistryDouble;
use axess::testing::store_double::StoreDouble;
use axess::testing::{
    MockClock, MockFactorStore, MockIdentityStore, MockOAuthProvider, tenant, tenant_record_at,
    test_edge, test_signing_key, user, user_record_at,
};
use axess::{
    App, AuthGate, AuthSession, AuthStack, MemorySessionStore, RouterGates, SessionOnly,
    SessionPrincipals, Sessions, Stacked,
};
use axum::body::Body;
use axum::extract::Path;
use axum::http::{Request, StatusCode, header};
use axum::{Router, routing::get};
use std::net::SocketAddr;
use std::sync::Arc;
use tower::ServiceExt;

type Service = Arc<AuthnService<MockIdentityStore, MockFactorStore>>;
type Audited = RequestAuthnService<MockIdentityStore, MockFactorStore>;

pub const ALICE: &str = "alice@globex";
pub const GUEST: &str = "guest";
pub const ASKED: &str = "asked";
pub const SIGNED_IN: &str = "signed in";

const PROVIDER: &str = "sso";
const CLAIMS: &str = "app.claims";
const RETURN_TO: &str = "app.return_to";
const PROFILE: &str = "app.profile";

fn local_user() -> User {
    user_record_at("alice", "globex", MockClock::reference_time())
}

/// Begins a login for the tenant in the path and answers its `state`.
async fn login(
    App(service): App<Service>,
    Path(label): Path<String>,
    session: AuthSession,
) -> String {
    assert!(session.set_custom(RETURN_TO, "/home".into()).await);
    let options = OAuthLoginOptions::default();
    let begun = service
        .begin_oauth_login_in_tenant(PROVIDER, &options, &tenant(&label), &session)
        .await;
    match begun {
        Ok((_, state)) => state,
        Err(e) => format!("refused: {e}"),
    }
}

/// Begins a login that names no tenant.
async fn login_anywhere(App(service): App<Service>, session: AuthSession) -> String {
    let options = OAuthLoginOptions::default();
    match service
        .begin_oauth_login(PROVIDER, &options, &session)
        .await
    {
        Ok((_, state)) => state,
        Err(e) => format!("refused: {e}"),
    }
}

async fn finish(
    service: &Audited,
    state: &str,
    session: &AuthSession,
) -> Result<OAuthClaims, String> {
    let route = OAuthCallbackRoute::global(PROVIDER);
    service
        .finish_oauth_login(route, "code", state, None, session)
        .await
        .map_err(|e| format!("refused: {e}"))
}

async fn complete(service: &Audited, claims: &OAuthClaims, session: &AuthSession) -> String {
    let user = local_user();
    match service.complete_oauth_login(&user, claims, session).await {
        Ok(()) => SIGNED_IN.into(),
        Err(e) => format!("refused: {e}"),
    }
}

/// The callback that signs the user in at once, and takes a value of its own
/// from the session on the way. Keep such a step when you put your own
/// handler here: taking a value reads the session again, and that is the
/// moment at which a second login gets in between.
async fn callback(
    App(service): App<Service>,
    Path(state): Path<String>,
    session: AuthSession,
    audit: RequestAudit,
) -> String {
    let service = service.with_audit_context(audit);
    match finish(&service, &state, &session).await {
        Ok(claims) => {
            session.take_custom(RETURN_TO).await;
            complete(&service, &claims, &session).await
        }
        Err(refused) => refused,
    }
}

/// The callback of an application that asks something first (which account,
/// a consent). `confirm` signs the user in.
async fn callback_then_ask(
    App(service): App<Service>,
    Path(state): Path<String>,
    session: AuthSession,
    audit: RequestAudit,
) -> String {
    match finish(&service.with_audit_context(audit), &state, &session).await {
        Ok(claims) => {
            let claims = serde_json::to_value(&claims).expect("claims serialize");
            assert!(session.set_custom(CLAIMS, claims).await);
            ASKED.into()
        }
        Err(refused) => refused,
    }
}

async fn confirm(App(service): App<Service>, session: AuthSession, audit: RequestAudit) -> String {
    let Some(claims) = session.get_custom(CLAIMS).await else {
        return "refused: nothing to confirm".into();
    };
    let claims = serde_json::from_value(claims).expect("the claims this application stored");
    complete(&service.with_audit_context(audit), &claims, &session).await
}

/// `confirm` of an application that first tries to keep `bytes` of its own in
/// the session, such as a profile.
async fn confirm_keeping(
    app: App<Service>,
    Path(bytes): Path<usize>,
    session: AuthSession,
    audit: RequestAudit,
) -> String {
    keep(Path(bytes), session.clone()).await;
    confirm(app, session, audit).await
}

/// Keeps `bytes` of the application's own in the session, or is refused.
async fn keep(Path(bytes): Path<usize>, session: AuthSession) -> &'static str {
    let profile = "p".repeat(bytes);
    let kept = session
        .mutate_custom(|own| own.insert(PROFILE.into(), profile.into()))
        .await;
    match kept {
        Some(_) => "kept",
        None => "refused",
    }
}

/// How many bytes `keep` left for this request.
async fn kept(session: AuthSession) -> String {
    let profile = session.get_custom(PROFILE).await;
    let bytes = profile.and_then(|p| p.as_str().map(str::len));
    bytes.unwrap_or(0).to_string()
}

async fn whoami(session: AuthSession) -> String {
    match session.authenticated_ids().await {
        None => GUEST.into(),
        Some((id, of)) if id == user("alice") && of == tenant("globex") => ALICE.into(),
        Some(_) => "somebody else".into(),
    }
}

/// The application over a memory store and registry that `hooks` stand in
/// front of.
pub fn two_tenants(
    hooks: impl FnOnce(
        StoreDouble<MemorySessionStore>,
        RegistryDouble,
    ) -> (StoreDouble<MemorySessionStore>, RegistryDouble),
) -> Browser {
    let clock = MockClock::at_reference();
    let now = MockClock::reference_time();
    let (store, registry) = hooks(
        StoreDouble::over(MemorySessionStore::new().with_clock(Arc::new(clock.clone()))),
        RegistryDouble::over(
            axess::MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())),
        ),
    );
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(tenant_record_at("acme", now))
        .with_tenant(tenant_record_at("globex", now))
        .with_user(local_user());
    let provider = MockOAuthProvider::new(PROVIDER)
        .with_clock(Arc::new(clock.clone()))
        .with_user("alice", "alice@example.com", vec![], vec![]);
    let service: Service = Arc::new(
        AuthnService::builder(identity, MockFactorStore::new())
            .with_clock(clock)
            .with_registry(registry)
            .with_oauth_provider(provider)
            .build(),
    );
    let sessions = || {
        service
            .sessions(store.clone(), test_signing_key(7))
            .expect("the service has a registry")
            .with_secure(false)
    };
    let account = Router::new()
        .route("/account", get(whoami))
        .gate_routes(AuthGate::live(service.session_validator()));
    let routes: Router<Stacked<SessionOnly, Service>> = Router::new()
        .route("/login", get(login_anywhere))
        .route("/login/{tenant}", get(login))
        .route("/callback/{state}", get(callback))
        .route("/callback-then-ask/{state}", get(callback_then_ask))
        .route("/confirm", get(confirm))
        .route("/confirm-keeping/{bytes}", get(confirm_keeping))
        .route("/keep/{bytes}", get(keep))
        .route("/kept", get(kept))
        .route("/whoami", get(whoami))
        .merge(account);
    let app = serve(service.clone(), routes, sessions());
    let earlier = serve(
        service.clone(),
        Router::new().route("/keep/{bytes}", get(keep)),
        sessions().with_max_custom_bytes(100 * 1024),
    );
    Browser {
        app,
        earlier,
        cookie: None,
    }
}

fn serve(
    service: Service,
    routes: Router<Stacked<SessionOnly, Service>>,
    sessions: Sessions<StoreDouble<MemorySessionStore>>,
) -> Router {
    let stack = AuthStack::new(service, test_edge());
    let routes = stack
        .session_without_csrf(routes)
        .sessions(sessions, SessionPrincipals::session())
        .expect("the session settings stand");
    let peer = SocketAddr::from(([127, 0, 0, 1], 40_000));
    stack.edge(routes).serve().into_test_router(peer)
}

/// A browser. A clone is another tab: it holds the same cookie and keeps
/// what it is answered to itself.
#[derive(Clone)]
pub struct Browser {
    app: Router,
    /// The application as it was before its limit was lowered.
    earlier: Router,
    cookie: Option<String>,
}

impl Browser {
    pub async fn open(&mut self, path: &str) -> (StatusCode, String) {
        self.send(self.app.clone(), path).await
    }

    /// Keeps `bytes` in the session through the same application under a
    /// higher limit, as a deployment that lowered it finds them. Under the
    /// present limit no edit stores more than fits.
    pub async fn keep_under_an_earlier_limit(&mut self, bytes: usize) {
        let kept = self
            .send(self.earlier.clone(), &format!("/keep/{bytes}"))
            .await;
        assert_eq!(kept, (StatusCode::OK, "kept".into()), "{bytes} bytes");
    }

    async fn send(&mut self, app: Router, path: &str) -> (StatusCode, String) {
        let mut request = Request::get(path);
        if let Some(cookie) = &self.cookie {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).expect("a request");
        let Ok(answer) = app.oneshot(request).await;
        if let Some(set) = answer.headers().get(header::SET_COOKIE) {
            let set = set.to_str().expect("an ASCII cookie");
            self.cookie = set.split(';').next().map(str::to_owned);
        }
        let status = answer.status();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .expect("a body");
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// Opens `path` in another tab, for a race: the tab and its answer.
    pub fn tab(&self, path: String) -> impl Future<Output = (Self, String)> + Send + use<> {
        let mut tab = self.clone();
        async move {
            let answer = tab.body(&path).await;
            (tab, answer)
        }
    }

    pub async fn body(&mut self, path: &str) -> String {
        self.open(path).await.1
    }
}
