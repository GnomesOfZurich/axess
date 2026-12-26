//! A password that was replaced signs nobody in, wherever the change falls
//! between the store calls of the requests that still verify the old one. One
//! that stands signs in, also when the form is submitted twice.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::cell::RefCell;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use axess_core::authn::factor::{FactorCredential, FactorKind, ZeroizedString};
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
    service: Service,
    clock: MockClock,
}

impl World {
    fn new() -> Self {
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
        .allow_plaintext_factor_secrets()
        .build();
        let service: Service =
            Arc::new(service.with_audit_context(RequestAudit::for_test(AuditContext::default())));
        let begin = {
            let service = service.clone();
            move |session: AuthSession| async move {
                let begun = service.begin_login("alice", "default", &session).await;
                begun.map_or("refused", |_| "begun")
            }
        };
        let verify = {
            let service = service.clone();
            move |session: AuthSession| async move {
                let old = FactorCredential::Password(ZeroizedString::new("Sample2+"));
                match service.verify_factor(&old, &session).await {
                    Ok(FactorOutcome::Authenticated) => "signed in",
                    _ => "refused",
                }
            }
        };
        let step_up = {
            let service = service.clone();
            move |session: AuthSession| async move {
                let factors = vec![FactorKind::Password];
                let begun = service.begin_step_up(&session, factors).await;
                begun.map_or("refused", |_| "begun")
            }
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
                .route("/begin", get(begin))
                .route("/verify", get(verify))
                .route("/step-up", get(step_up))
                .route("/who", get(who)),
            Sessions::new(
                Stepped(MemorySessionStore::new().with_clock(Arc::new(clock.clone()))),
                axess_core::testing::test_signing_key(46),
                registry.handle(),
                UnrecordedSessionEnds::insecure(),
            )
            .with_clock(clock.clone())
            .with_secure(false),
        );
        Self {
            app,
            service,
            clock,
        }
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

    /// Replace the password, a second after what came before and a second
    /// before what follows.
    fn replace_the_password(&self) {
        self.clock.advance_secs(1);
        let replaced = blocking(async {
            let lifetime = Duration::from_secs(300);
            let token = self
                .service
                .begin_password_reset("alice", "default", lifetime)
                .await
                .expect("the store answers")
                .expect("alice is known");
            self.service
                .complete_password_reset(&common::uid("u1"), &token, "A-long-new-passphrase-9!")
                .await
        });
        assert!(replaced.expect("the store answers"));
        self.clock.advance_secs(1);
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

/// Two requests verify the old password of one login. Both come to their
/// store call number `at` when the password is replaced; then the first goes on
/// to its call number `held` and waits there while the second answers. The
/// cookies that are signed in at the end, or `None` when there is no such call.
fn signed_in_after(at: usize, held: usize) -> Option<Vec<&'static str>> {
    let world = World::new();
    let (_, begun) = world.open("/begin", None);
    let first = world.start("/verify", begun.clone());
    let second = world.start("/verify", begun.clone());
    let there = first.run_to(at) && second.run_to(at);
    world.replace_the_password();
    let there = there && first.run_to(held);
    let second = second.finish();
    let first = first.finish();
    let cookies = [
        ("the first", first),
        ("the second", second),
        ("the old", begun),
    ];
    let signed_in = cookies
        .into_iter()
        .filter(|(_, cookie)| cookie.is_some() && world.open("/who", cookie.clone()).0 == "alice");
    there.then(|| signed_in.map(|(which, _)| which).collect())
}

/// Bound: every call the password can be replaced before, and for each every
/// call of the first request at which the second overtakes it.
#[test]
fn a_replaced_password_signs_nobody_in() {
    let (mut wrong, mut runs) = (Vec::new(), 0);
    let mut at = 1;
    loop {
        let calls: Vec<_> = (at..at + 24)
            .map(|held| std::thread::spawn(move || (held, signed_in_after(at, held))))
            .collect();
        let found: Vec<_> = calls.into_iter().map(|run| run.join().unwrap()).collect();
        assert!(
            found[23].1.is_none(),
            "a login makes more calls than are tried"
        );
        if found[0].1.is_none() {
            break;
        }
        for (held, signed_in) in found {
            let Some(signed_in) = signed_in else { continue };
            runs += 1;
            if !signed_in.is_empty() {
                wrong.push(format!(
                    "replaced before call {at}, held at {held}: {signed_in:?}"
                ));
            }
        }
        at += 1;
    }
    println!("{runs} orders");
    assert!(at > 5 && runs > 20, "{at} calls, {runs} orders");
    assert_eq!(wrong, Vec::<String>::new(), "of {runs} orders");
}

/// Without a change of the password both are answered, and the login stands.
#[test]
fn the_password_that_stands_signs_in() {
    let world = World::new();
    let (_, begun) = world.open("/begin", None);
    let (answered, cookie) = world.open("/verify", begun);
    assert_eq!(answered, "signed in");
    assert_eq!(world.open("/who", cookie).0, "alice");
}

/// The form of a login, or of a step-up of a session that is signed in, is
/// submitted twice. Both requests have loaded the session, which is their first
/// call, when the first goes on to its call number `held` and waits there while
/// the second answers. Who the browser is at the end, with every cookie it was
/// given, or `None` when there is no such call.
fn who_after_two_submits(step_up: bool, held: usize) -> Option<String> {
    let world = World::new();
    let (_, mut jar) = world.open("/begin", None);
    if step_up {
        for (path, answers) in [("/verify", "signed in"), ("/step-up", "begun")] {
            let (answered, cookie) = world.open(path, jar.clone());
            assert_eq!(answered, answers);
            jar = cookie.or(jar);
        }
    }
    let first = world.start("/verify", jar.clone());
    let second = world.start("/verify", jar.clone());
    let there = second.run_to(2) && first.run_to(held);
    let second = second.finish();
    let first = first.finish();
    let who = world.open("/who", first.or(second).or(jar)).0;
    there.then_some(who)
}

/// Bound: every call of the first request at which the second overtakes it.
fn two_submits_sign_in(step_up: bool) {
    let runs: Vec<_> = (2..32)
        .map_while(|held| Some((held, who_after_two_submits(step_up, held)?)))
        .collect();
    assert!((8..30).contains(&runs.len()), "{} orders", runs.len());
    let wrong: Vec<_> = runs.iter().filter(|(_, who)| who != "alice").collect();
    assert!(wrong.is_empty(), "{wrong:?} of {} orders", runs.len());
}

/// The request that comes second to the login's stamp is refused, and leaves
/// the session to the one that took it.
#[test]
fn a_login_submitted_twice_signs_in() {
    two_submits_sign_in(false);
}

#[test]
fn a_step_up_submitted_twice_keeps_the_session_signed_in() {
    two_submits_sign_in(true);
}
