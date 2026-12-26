//! A person who is signed in goes through the provider again, and that login
//! does not stand: the handler gives it up, or its audit row is refused. The
//! browser is left a guest, so the registry holds nothing for the person, the
//! entry of the session the login replaced included.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

use std::sync::Arc;
use std::time::Duration;

use axess_core::authn::service::{AuthnService, RequestAuthnService};
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_factors::oauth::OAuthClaims;
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

const PATIENCE: Duration = Duration::from_millis(250);

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

/// Who keeps the session registry.
#[derive(Debug, Clone, Copy)]
enum Registry {
    Both,
    Service,
}

struct World {
    app: Router,
    identity: MockIdentityStore,
    registry: MemorySessionRegistry,
    jar: Option<String>,
}

/// Complete Alice's login at the provider, whose callback is finished, waiting
/// no longer than [`PATIENCE`].
async fn complete(service: &Service, session: &AuthSession, sid: String) -> &'static str {
    let claims = OAuthClaims {
        provider: "idp".into(),
        subject: "idp-u1".to_owned(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some(sid),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    };
    let login = FinishedLogin {
        claims: &claims,
        at: common::start(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("idp".into()),
        begun_for: BegunFor::NoTenant,
    };
    leave_finished_login(session, login).await;
    let user = common::test_user("u1", "alice");
    let work = service.complete_oauth_login(&user, &claims, session);
    match tokio::time::timeout(PATIENCE, work).await {
        Ok(Ok(())) => "done",
        Ok(Err(_)) => "refused",
        Err(_) => "gave up",
    }
}

impl World {
    fn new(kept: Registry) -> Self {
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(common::test_user("u1", "alice"));
        let service: Service = Arc::new(
            AuthnService::builder(identity.clone(), MockFactorStore::new())
                .with_clock(clock.clone())
                .with_registry(registry.clone())
                .build()
                .with_audit_context(RequestAudit::for_test(AuditContext::default())),
        );
        let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
        let key = axess_core::testing::test_signing_key(62);
        let ends = UnrecordedSessionEnds::insecure();
        let sessions = match kept {
            Registry::Both => {
                Sessions::new(store, key, registry.clone().handle(), ends).with_clock(clock.clone())
            }
            Registry::Service => {
                Sessions::without_registry_insecure(store, key, ends).with_clock(clock.clone())
            }
        };
        let log_in = move |session: AuthSession, Path(sid): Path<String>| async move {
            complete(&service, &session, sid).await
        };
        let who = |session: AuthSession| async move {
            if session.is_authenticated().await {
                "alice"
            } else {
                "guest"
            }
        };
        let app = common::serve_session_only(
            Router::new()
                .route("/in/{sid}", get(log_in))
                .route("/who", get(who)),
            sessions.with_secure(false),
        );
        Self {
            app,
            identity,
            registry,
            jar: None,
        }
    }

    async fn open(&mut self, path: &str) -> String {
        let mut request = Request::get(path);
        if let Some(cookie) = &self.jar {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        if let Some(set) = answer.headers().get(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            self.jar = Some(pair.to_owned());
        }
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    async fn held(&self) -> usize {
        let held = self.registry.active_sessions(&common::uid("u1")).await;
        held.unwrap().len()
    }
}

#[tokio::test(start_paused = true)]
async fn a_second_login_given_up_leaves_no_entry_of_the_session_it_replaced() {
    for kept in [Registry::Both, Registry::Service] {
        let mut w = World::new(kept);
        assert_eq!(w.open("/in/s1").await, "done");
        assert_eq!(w.held().await, 1);

        w.identity.arm_record_event_hang();
        assert_eq!(w.open("/in/s2").await, "gave up");
        w.identity.disarm_record_event_hang();

        assert_eq!(w.open("/who").await, "guest", "{kept:?}");
        assert_eq!(w.held().await, 0, "{kept:?}: nobody holds a session");
    }
}

#[tokio::test(start_paused = true)]
async fn a_second_login_refused_leaves_no_entry_of_the_session_it_replaced() {
    for kept in [Registry::Both, Registry::Service] {
        let mut w = World::new(kept);
        assert_eq!(w.open("/in/s1").await, "done");
        assert_eq!(w.held().await, 1);

        w.identity.arm_record_event_failure();
        assert_eq!(w.open("/in/s2").await, "refused");
        w.identity.disarm_record_event_failure();

        assert_eq!(w.open("/who").await, "guest", "{kept:?}");
        assert_eq!(w.held().await, 0, "{kept:?}: nobody holds a session");
    }
}
