//! The secret of a sign-up posted twice at once, as by a double click on the
//! link in the mail. The post that took the claim on the session completes
//! the sign-up; the other is refused before it registers or creates anything.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axess_core::authn::service::{AuthnService, RequestAuthnService, SignupOutcome};
use axess_core::authn::store::IdentityLookup;
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore};
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryCall, RegistryDouble};
use axum::extract::Path;
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tokio::sync::Notify;
use tower::ServiceExt;

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

/// Holds the first registration asked for, once it is made.
#[derive(Clone, Default)]
struct Hold {
    taken: Arc<AtomicBool>,
    reached: Arc<Notify>,
    let_go: Arc<Notify>,
}

impl Hold {
    async fn pass(&self) {
        if !self.taken.swap(true, Ordering::SeqCst) {
            self.reached.notify_one();
            self.let_go.notified().await;
        }
    }
}

fn site(clock: MockClock, people: &MockIdentityStore, hold: Hold) -> Router {
    let entries = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let registry = RegistryDouble::over(entries).after(move |call, _| {
        let hold = hold.clone();
        async move {
            if matches!(call, RegistryCall::Register { .. }) {
                hold.pass().await;
            }
        }
    });
    let service = AuthnService::builder(people.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .allow_plaintext_factor_secrets()
        .build();
    let service: Service =
        Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
    let begin = {
        let service = service.clone();
        move |session: AuthSession| async move {
            let carol = common::test_user("u3", "carol");
            let begun = service.begin_signup(carol, None, "default", &session).await;
            let Ok(SignupOutcome::Started(Some(sent))) = begun else {
                panic!("expected a secret");
            };
            sent.secret().to_owned()
        }
    };
    let complete = move |session: AuthSession, Path(secret): Path<String>| async move {
        let completed = service.complete_signup(&session, &secret).await;
        completed.map_or_else(
            |refusal| format!("{refusal:?}"),
            |()| "completed".to_owned(),
        )
    };
    let who = |session: AuthSession| async move {
        let carol = session.user_id().await == Some(common::uid("u3"));
        if carol { "carol" } else { "guest" }
    };
    let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
    let key = axess_core::testing::test_signing_key(48);
    let ends = UnrecordedSessionEnds::insecure();
    let sessions = Sessions::new(store, key, registry.handle(), ends).with_clock(clock);
    common::serve_session_only(
        Router::new()
            .route("/sign-up", get(begin))
            .route("/sign-up/{secret}", get(complete))
            .route("/who", get(who)),
        sessions.with_secure(false),
    )
}

/// Open `path`: the body, and the cookie it set, else the one it was sent.
async fn open(app: Router, path: String, cookie: Option<String>) -> (String, Option<String>) {
    let mut request = Request::get(path);
    if let Some(cookie) = &cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let answer = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let set = answer.headers().get(header::SET_COOKIE);
    let set = set.map(|set| set.to_str().unwrap().split(';').next().unwrap().to_owned());
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    (String::from_utf8(body.to_vec()).unwrap(), set.or(cookie))
}

#[tokio::test]
async fn of_two_posts_of_the_secret_the_first_completes_the_signup() {
    let clock = common::test_clock();
    let people = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(common::test_tenant());
    let hold = Hold::default();
    let app = site(clock, &people, hold.clone());
    let (secret, jar) = open(app.clone(), "/sign-up".to_owned(), None).await;
    let post = format!("/sign-up/{secret}");

    let first = tokio::spawn(open(app.clone(), post.clone(), jar.clone()));
    hold.reached.notified().await;
    let (second, _) = open(app.clone(), post, jar).await;
    let carol = people.get_user(&common::uid("u3")).await.unwrap();
    assert!(carol.is_none(), "the refused post creates no account");
    hold.let_go.notify_one();
    let (first, jar) = first.await.unwrap();

    assert_eq!((first.as_str(), second.as_str()), ("completed", "NoFlow"));
    assert_eq!(open(app, "/who".to_owned(), jar).await.0, "carol");
}
