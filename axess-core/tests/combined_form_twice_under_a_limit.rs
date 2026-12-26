//! The combined form (name and password in one) submitted twice at once over a
//! guest's stored session, under a limit of sessions per user. No login was
//! begun on the session, so no stamp stands in its row for one of the two
//! requests to lose: both register, and the second makes room for itself.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::cell::RefCell;
use std::num::NonZeroUsize;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use axess_core::authn::ids::UserId;
use axess_core::authn::service::{AuthnService, FactorOutcome, RequestAuthnService};
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionStore,
};
use axess_core::session::{SessionData, SessionKey, Sessions, UnrecordedSessionEnds};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{CallLog, MockFactorStore, MockIdentityStore};
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use tower::ServiceExt;

/// Where one request stands: how many store calls it came to, and how many it
/// may make.
#[derive(Default)]
struct Steps {
    state: Mutex<Standing>,
    moved: Condvar,
}

#[derive(Default)]
struct Standing {
    came_to: usize,
    allowed: usize,
    answered: bool,
}

thread_local! {
    /// The steps of the request this thread serves.
    static SERVED: RefCell<Option<Arc<Steps>>> = const { RefCell::new(None) };
}

/// Wait until the request this thread serves may make its next store call.
fn before_a_store_call() {
    let Some(steps) = SERVED.with_borrow(Clone::clone) else {
        return;
    };
    let mut standing = steps.state.lock().unwrap();
    standing.came_to += 1;
    let call = standing.came_to;
    steps.moved.notify_all();
    drop(
        steps
            .moved
            .wait_while(standing, |now| now.allowed < call)
            .unwrap(),
    );
}

/// The session store, every call of which is a step.
#[derive(Clone)]
struct Stepped(MemorySessionStore);

type Unanswered = <MemorySessionStore as SessionStore>::Error;

impl SessionStore for Stepped {
    type Error = Unanswered;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        MemorySessionStore::is_unreadable_row(error)
    }

    async fn find_sessions_for_user(
        &self,
        user: &UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Unanswered> {
        before_a_store_call();
        self.0.find_sessions_for_user(user, limit).await
    }

    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Unanswered> {
        before_a_store_call();
        self.0.load(key).await
    }

    async fn save(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<(), Unanswered> {
        before_a_store_call();
        self.0.save(key, data, ttl).await
    }

    async fn delete(&self, key: &SessionKey) -> Result<(), Unanswered> {
        before_a_store_call();
        self.0.delete(key).await
    }

    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Unanswered> {
        before_a_store_call();
        self.0.cycle(old, new, data, ttl, require_old).await
    }

    async fn update(
        &self,
        key: &SessionKey,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<bool, Unanswered> {
        before_a_store_call();
        self.0.update(key, data, ttl).await
    }

    async fn update_if_revision(
        &self,
        key: &SessionKey,
        expected_revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Unanswered> {
        before_a_store_call();
        self.0
            .update_if_revision(key, expected_revision, data, ttl)
            .await
    }

    async fn prune_expired(&self) -> Result<u64, Unanswered> {
        self.0.prune_expired().await
    }
}

/// The calls of a login the mock stores log, which the reads of the factors
/// themselves are not.
const STEPS_OF_A_LOGIN: [&str; 10] = [
    "get_user",
    "get_user_in_tenant",
    "account_status",
    "reserve_attempt",
    "release_attempt",
    "clear_throttle",
    "failed_attempts",
    "record_last_login",
    "record_event",
    "available_methods",
];

/// A request under way on a thread of its own.
struct Underway {
    steps: Arc<Steps>,
    thread: std::thread::JoinHandle<Option<String>>,
}

impl Underway {
    /// Let it run until it comes to its store call number `call`. Whether it
    /// did: a request that makes fewer calls has answered.
    fn run_to(&self, call: usize) -> bool {
        let mut standing = self.steps.state.lock().unwrap();
        standing.allowed = call - 1;
        self.steps.moved.notify_all();
        let standing = self
            .steps
            .moved
            .wait_while(standing, |now| now.came_to < call && !now.answered)
            .unwrap();
        !standing.answered
    }

    /// Let it run to its end, and answer the cookie it set.
    fn finish(self) -> Option<String> {
        self.steps.state.lock().unwrap().allowed = usize::MAX;
        self.steps.moved.notify_all();
        self.thread.join().expect("the request answers")
    }
}

type Service = Arc<RequestAuthnService<MockIdentityStore, MockFactorStore>>;

struct World {
    app: Router,
    clock: MockClock,
}

impl World {
    fn new(limit: usize) -> Self {
        let clock = common::test_clock();
        let log = CallLog::new();
        for call in STEPS_OF_A_LOGIN {
            log.on(call, before_a_store_call);
        }
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let service = AuthnService::builder(
            MockIdentityStore::new()
                .with_clock(clock.clone())
                .with_call_log(&log)
                .with_default_tenant(common::test_tenant())
                .with_user(common::test_user("u1", "alice")),
            MockFactorStore::new()
                .with_call_log(&log)
                .with_factor(common::user_scope(), common::password_config("Sample2+"))
                .with_method(&common::uid("u1"), common::password_method()),
        )
        .with_clock(clock.clone())
        .with_registry(registry.clone())
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .with_max_sessions_per_user(NonZeroUsize::new(limit).unwrap())
        .allow_plaintext_factor_secrets()
        .build();
        let service: Service =
            Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
        let entry = move |session: AuthSession| async move {
            match service
                .login_with_password("alice", "default", "Sample2+", &session)
                .await
            {
                Ok(FactorOutcome::Authenticated) => "signed in",
                _ => "refused",
            }
        };
        // The page with the form: reading the key stores the guest's session.
        let form = |session: AuthSession| async move { session.session_key().await.to_string() };
        let who = |session: AuthSession| async move {
            if session.is_authenticated().await {
                "alice"
            } else {
                "guest"
            }
        };
        let app = common::serve_session_only(
            Router::new()
                .route("/form", get(form))
                .route("/entry", get(entry))
                .route("/who", get(who)),
            Sessions::new(
                Stepped(MemorySessionStore::new().with_clock(Arc::new(clock.clone()))),
                axess_core::testing::test_signing_key(51),
                registry.handle(),
                UnrecordedSessionEnds::insecure(),
            )
            .with_clock(clock.clone())
            .with_secure(false),
        );
        Self { app, clock }
    }

    /// Open `path`: the body, and the cookie it set.
    fn open(&self, path: &'static str, cookie: Option<String>) -> (String, Option<String>) {
        blocking(answer(self.app.clone(), path, cookie))
    }

    /// Open `path` on a thread of its own, held before its first store call.
    fn start(&self, path: &'static str, cookie: Option<String>) -> Underway {
        let steps = Arc::new(Steps::default());
        let (app, served) = (self.app.clone(), steps.clone());
        let thread = std::thread::spawn(move || {
            SERVED.set(Some(served.clone()));
            let (_, cookie) = blocking(answer(app, path, cookie));
            served.state.lock().unwrap().answered = true;
            served.moved.notify_all();
            cookie
        });
        Underway { steps, thread }
    }
}

fn blocking<T>(work: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime")
        .block_on(work)
}

async fn answer(
    app: Router,
    path: &'static str,
    cookie: Option<String>,
) -> (String, Option<String>) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::empty()).unwrap();
    let answer = app.oneshot(request).await.unwrap();
    let cookie = answer
        .headers()
        .get(header::SET_COOKIE)
        .map(|set| set.to_str().unwrap().split(';').next().unwrap().to_owned());
    let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
        .await
        .unwrap();
    (String::from_utf8(body.to_vec()).unwrap(), cookie)
}

/// The form is submitted twice. Both requests load the guest's session and come
/// to their store call number `held`, the first ahead of the second; then the
/// first answers, and the second after it. Who the browser is at the end, or
/// `None` when they make no such call.
fn who_after(world: &World, held: usize) -> Option<String> {
    let jar = world.open("/form", None).1;
    assert!(jar.is_some(), "the guest's session is stored");
    let first = world.start("/entry", jar.clone());
    let second = world.start("/entry", jar.clone());
    let there = first.run_to(2) && second.run_to(2) && first.run_to(held) && second.run_to(held);
    let first = first.finish();
    let second = second.finish();
    let who = world.open("/who", second.or(first).or(jar)).0;
    there.then_some(who)
}

#[test]
fn a_combined_form_submitted_twice_under_a_limit_of_one_signs_in() {
    let (mut wrong, mut runs) = (Vec::new(), 0);
    for held in 2..=60 {
        let Some(who) = who_after(&World::new(1), held) else {
            break;
        };
        runs += 1;
        if who != "alice" {
            wrong.push(held);
        }
    }
    assert!((6..59).contains(&runs), "{runs} orders");
    assert_eq!(wrong, Vec::<usize>::new(), "of {runs} orders");
}

/// Two sessions are allowed: the other device's and the one this form makes.
#[test]
fn a_combined_form_submitted_twice_ends_no_session_of_another_device() {
    let (mut lost, mut runs) = (Vec::new(), 0);
    for held in 2..=60 {
        let world = World::new(2);
        let (answered, other_device) = world.open("/entry", None);
        assert_eq!(answered, "signed in");
        world.clock.advance_secs(1);
        if who_after(&world, held).is_none() {
            break;
        }
        runs += 1;
        if world.open("/who", other_device).0 != "alice" {
            lost.push(held);
        }
    }
    assert!((6..59).contains(&runs), "{runs} orders");
    assert_eq!(lost, Vec::<usize>::new(), "of {runs} orders");
}
