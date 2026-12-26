//! The application the requests are sent to: a real service, a session layer
//! held to a registry, and a store, each counted.

use std::sync::Arc;

use axess_clock::testing::MockClock;
use axess_core::MemorySessionRegistry;
use axess_core::authn::RequestAudit;
use axess_core::authn::factor::{FactorCredential, ZeroizedString};
use axess_core::authn::service::{AuthnService, FactorOutcome};
use axess_core::middleware::csrf::{CsrfConfig, CsrfFormToken};
use axess_core::session::store::{SessionRegistryAdapter, SessionRegistryHandle, SessionStore};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::stack::prelude::*;
use axess_core::stack::{Guarded, SessionOnly, Stacked};
use axess_core::testing::fixtures::{
    password_config, password_method, serve_guarded, serve_session_only, test_clock, test_tenant,
    test_user, uid, user_scope,
};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::{MockRng, test_key, test_signing_key};
use axess_core::{AuthGate, AuthSession};
use axum::Router;
use axum::routing::{get, post};
use tokio::runtime::Runtime;

use crate::client::{Client, runtime, text};
use crate::count::{Calls, Counted};

const PASSWORD: &str = "Sample2+";

type Service = AuthnService<MockIdentityStore, MockFactorStore>;

/// The parts an application is built from, and what they counted.
pub struct World {
    pub runtime: Runtime,
    pub clock: MockClock,
    pub registry: Calls,
    service: Arc<Service>,
    handle: Arc<dyn SessionRegistryHandle>,
}

impl World {
    pub fn new() -> Self {
        let clock = test_clock();
        let (registry, calls) =
            Counted::new(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice"));
        let factors = MockFactorStore::new()
            .with_factor(user_scope(), password_config(PASSWORD))
            .with_method(&uid("u1"), password_method());
        let service = AuthnService::builder(identity, factors)
            .with_clock(clock.clone())
            .with_registry(registry.clone())
            .build();
        Self {
            runtime: runtime(),
            clock,
            registry: calls,
            service: Arc::new(service),
            handle: Arc::new(SessionRegistryAdapter(registry)),
        }
    }

    fn sessions<S: SessionStore>(&self, store: S) -> Sessions<S> {
        Sessions::new(
            store,
            test_signing_key(42),
            Arc::clone(&self.handle),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(self.clock.clone())
        .with_rng(MockRng::new(7))
    }

    /// The gate that admits a live session alone.
    pub fn live_gate(&self) -> AuthGate {
        AuthGate::live(self.service.session_validator())
    }

    pub fn validator(&self) -> axess_core::authn::SessionValidator {
        self.service.session_validator()
    }

    /// The application with the session layer alone in front of its routes.
    pub fn session_only<S: SessionStore>(
        &self,
        store: S,
        more: Router<Stacked<SessionOnly>>,
    ) -> Router {
        serve_session_only(
            Router::new()
                .route("/", get(|| async { "ok" }))
                .route(
                    "/login",
                    post({
                        let service = Arc::clone(&self.service);
                        move |audit: RequestAudit, session: AuthSession| {
                            login(service, audit, session)
                        }
                    }),
                )
                .route("/who", get(who))
                .route("/visit", post(visit))
                .route("/live", get(who).gate(self.live_gate()))
                .merge(more),
            self.sessions(store),
        )
    }

    /// The application behind the CSRF check.
    pub fn guarded<S: SessionStore>(&self, store: S) -> Router {
        let routes: Router<Stacked<Guarded>> = Router::new()
            .route("/", get(|| async { "ok" }))
            .route("/act", post(|| async { "done" }))
            .route(
                "/form",
                get(|token: CsrfFormToken| async move { token.into_string() }),
            )
            .route(
                "/login",
                post({
                    let service = Arc::clone(&self.service);
                    move |audit: RequestAudit, session: AuthSession| login(service, audit, session)
                }),
            );
        serve_guarded(
            routes,
            CsrfConfig::new(test_key(43)).rng(MockRng::new(8)),
            self.sessions(store),
        )
    }

    /// A client signed in at `app` whose session was served once since.
    pub fn signed_in(&self, app: &Router) -> Client {
        let mut client = Client::default();
        let login = client.request("POST", "/login", &[]);
        client.send(&self.runtime, app, login);
        let who = client.request("GET", "/who", &[]);
        let answer = client.send(&self.runtime, app, who);
        assert_eq!(text(&self.runtime, answer), "user");
        client
    }
}

async fn who(session: AuthSession) -> &'static str {
    if session.is_authenticated().await {
        "user"
    } else {
        "guest"
    }
}

/// Changes the session, so that the request writes it.
async fn visit(session: AuthSession) -> &'static str {
    let visits = session.get_custom("visits").await;
    let visits = visits.and_then(|count| count.as_u64()).unwrap_or(0);
    assert!(session.set_custom("visits", (visits + 1).into()).await);
    "noted"
}

/// A whole password login in one request.
async fn login(service: Arc<Service>, audit: RequestAudit, session: AuthSession) -> &'static str {
    let service = service.with_audit_context(audit);
    service
        .begin_login("alice", "default", &session)
        .await
        .expect("a login begins");
    let password = FactorCredential::Password(ZeroizedString::new(PASSWORD));
    let outcome = service
        .verify_factor(&password, &session)
        .await
        .expect("a password is checked");
    assert!(matches!(outcome, FactorOutcome::Authenticated));
    "in"
}
