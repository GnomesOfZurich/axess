//! The registry entries and the answer of a sign-in the handler gave up on a
//! session that was signed in before it, and the entry a second login of the
//! same person replaces.

#![cfg(all(feature = "oauth", feature = "testing", feature = "memory"))]

mod hotp_code;
mod totp_code;

use std::sync::Arc;
use std::time::Duration;

use axess_clock::{Clock, testing::MockClock};
use axess_core::authn::factor::{FactorCredential, FactorKind};
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::types::User;
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_factors::oauth::{MockOAuthProvider, OAuthClaims, OAuthLoginOptions};
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Request, StatusCode, header},
    response::{IntoResponse, Redirect},
    routing::get,
};
use totp_code::generate_totp_code;
use tower::ServiceExt;

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const PATIENCE: Duration = Duration::from_millis(250);

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

/// Who keeps the session registry.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Registry {
    Both,
    Service,
}

struct World {
    app: Router,
    clock: MockClock,
    identity: MockIdentityStore,
    registry: MemorySessionRegistry,
    jar: Option<String>,
}

fn person(label: &str) -> User {
    common::test_user(label, if label == "u1" { "alice" } else { "bob" })
}

fn claims(user: &str, sid: &str) -> OAuthClaims {
    OAuthClaims {
        provider: "idp".into(),
        subject: format!("idp-{user}"),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: Some(sid.to_owned()),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

/// Complete a provider's login of `user` whose callback is finished, waiting
/// no longer than [`PATIENCE`].
async fn complete(service: &Service, session: &AuthSession, user: &str, sid: &str) -> &'static str {
    let claims = claims(user, sid);
    let login = FinishedLogin {
        claims: &claims,
        at: common::start(),
        issuer: Some("https://idp.example.org"),
        kind: FederatedProvider::Custom("idp".into()),
        begun_for: BegunFor::NoTenant,
    };
    leave_finished_login(session, login).await;
    let user = person(user);
    let work = service.complete_oauth_login(&user, &claims, session);
    match tokio::time::timeout(PATIENCE, work).await {
        Ok(Ok(())) => "done",
        Ok(Err(_)) => "refused",
        Err(_) => "gave up",
    }
}

async fn who(session: AuthSession) -> &'static str {
    if !session.is_authenticated().await {
        "guest"
    } else if session.user_id().await == Some(common::uid("u1")) {
        "alice"
    } else {
        "bob"
    }
}

impl World {
    fn new(kept: Registry) -> Self {
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(person("u1"))
            .with_user(person("u2"));
        let factors =
            MockFactorStore::new().with_factor(common::user_scope(), common::totp_config(SECRET));
        let service = AuthnService::builder(identity.clone(), factors)
            .with_clock(clock.clone())
            .with_registry(registry.clone())
            .with_oauth_provider(
                MockOAuthProvider::new("other-idp").with_clock(Arc::new(clock.clone())),
            )
            .allow_plaintext_factor_secrets()
            .build();
        let service: Service =
            Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
        let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
        let key = axess_core::testing::test_signing_key(49);
        let ends = UnrecordedSessionEnds::insecure();
        let sessions = match kept {
            Registry::Both => {
                Sessions::new(store, key, registry.clone().handle(), ends).with_clock(clock.clone())
            }
            Registry::Service => {
                Sessions::without_registry_insecure(store, key, ends).with_clock(clock.clone())
            }
        };
        let log_in = {
            let service = service.clone();
            move |session: AuthSession, Path((user, sid)): Path<(String, String)>| async move {
                complete(&service, &session, &user, &sid).await
            }
        };
        // A login that takes too long sends the browser to another provider.
        let or_other_provider = {
            let (service, identity) = (service.clone(), identity.clone());
            move |session: AuthSession, Path((user, sid)): Path<(String, String)>| async move {
                let answer = complete(&service, &session, &user, &sid).await;
                if answer != "gave up" {
                    return answer.into_response();
                }
                identity.disarm_record_event_hang();
                let options = OAuthLoginOptions::default();
                match service
                    .begin_oauth_login("other-idp", &options, &session)
                    .await
                {
                    Ok((url, _)) => Redirect::to(url.as_str()).into_response(),
                    Err(_) => "no provider".into_response(),
                }
            }
        };
        let step_up = {
            let service = service.clone();
            move |session: AuthSession| async move {
                let begun = service
                    .begin_step_up(&session, vec![FactorKind::Totp])
                    .await;
                begun.map_or("refused", |_| "begun")
            }
        };
        let verify = {
            let service = service.clone();
            move |session: AuthSession, Path(code): Path<String>| async move {
                let code = FactorCredential::OtpCode(code.into());
                let work = service.verify_factor(&code, &session);
                match tokio::time::timeout(PATIENCE, work).await {
                    Ok(Ok(FactorOutcome::Authenticated)) => "done",
                    Ok(_) => "refused",
                    Err(_) => "gave up",
                }
            }
        };
        let app =
            common::serve_session_only(
                Router::new()
                    .route("/who", get(who))
                    .route(
                        "/key",
                        get(|session: AuthSession| async move {
                            session.session_key().await.to_string()
                        }),
                    )
                    .route("/in/{user}/{sid}", get(log_in))
                    .route("/in-or-other/{user}/{sid}", get(or_other_provider))
                    .route("/step-up", get(step_up))
                    .route("/verify/{code}", get(verify)),
                sessions.with_secure(false),
            );
        Self {
            app,
            clock,
            identity,
            registry,
            jar: None,
        }
    }

    /// Open `path` as a browser that keeps the cookie it is given.
    async fn open(&mut self, path: &str) -> (StatusCode, String) {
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
        let status = answer.status();
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    async fn body(&mut self, path: &str) -> String {
        self.open(path).await.1
    }

    /// The keys the registry holds for Alice.
    async fn held(&self) -> Vec<String> {
        let user = common::uid("u1");
        let held = self.registry.active_sessions(&user).await.unwrap();
        held.iter().map(ToString::to_string).collect()
    }
}

/// Bob is signed in, Alice's login begins in the same browser, and the handler
/// gives it up: nobody is signed in, and the registry holds neither of them.
#[tokio::test(start_paused = true)]
async fn a_login_of_another_person_given_up_leaves_nobody_signed_in() {
    let mut w = World::new(Registry::Both);
    assert_eq!(w.body("/in/u2/s1").await, "done");
    assert_eq!(w.body("/who").await, "bob");

    w.identity.arm_record_event_hang();
    assert_eq!(w.body("/in/u1/s2").await, "gave up");
    w.identity.disarm_record_event_hang();

    assert_eq!(w.held().await, Vec::<String>::new());
    assert_eq!(w.body("/who").await, "guest");
}

/// Under a layer without a registry the service moves the entry of a step-up
/// itself. A step-up given up leaves no entry, under the key it had or the one
/// it was to have.
#[tokio::test(start_paused = true)]
async fn a_step_up_given_up_leaves_no_entry_the_service_moved() {
    let mut w = World::new(Registry::Service);
    assert_eq!(w.body("/in/u1/s1").await, "done");
    assert_eq!(w.body("/step-up").await, "begun");
    let key = w.body("/key").await;
    assert_eq!(w.held().await, vec![key]);

    w.clock.advance_secs(60);
    let now = w.clock.now().try_into().unwrap();
    let verify = format!("/verify/{}", generate_totp_code(SECRET, now));
    w.identity.arm_record_event_hang();
    assert_eq!(w.body(&verify).await, "gave up");
    w.identity.disarm_record_event_hang();

    assert_eq!(w.body("/who").await, "guest");
    assert_eq!(w.held().await, Vec::<String>::new());
}

/// The handler gives a login up and begins another at a provider in the same
/// session, which is not stored: the browser is not sent there without the
/// ceremony it would come back to.
#[tokio::test(start_paused = true)]
async fn an_oauth_login_begun_in_a_login_given_up_is_not_answered_as_begun() {
    let mut w = World::new(Registry::Both);
    w.identity.arm_record_event_hang();
    let (status, _) = w.open("/in-or-other/u1/s1").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

/// A person who is signed in goes through the provider again, which starts a
/// provider session of its own: the browser holds one session, and the
/// registry one entry.
#[tokio::test(start_paused = true)]
async fn a_second_provider_login_of_the_same_person_leaves_one_entry() {
    let mut w = World::new(Registry::Both);
    assert_eq!(w.body("/in/u1/s1").await, "done");
    assert_eq!(w.body("/in/u1/s2").await, "done");
    assert_eq!(w.body("/who").await, "alice");
    let key = w.body("/key").await;
    assert_eq!(w.held().await, vec![key]);
}
