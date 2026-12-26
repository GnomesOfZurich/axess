//! The form of a login submitted twice, in the orders that
//! `login_password_change_race.rs` leaves out: the second request arrives once
//! the first has taken the login's stamp, or the refused one has already
//! registered, moved an entry, or goes through the combined form. The password
//! is right and stands throughout, so the browser ends signed in.

#![cfg(all(feature = "testing", feature = "memory"))]

use std::cell::RefCell;
use std::num::NonZeroUsize;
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

/// What a world differs in from the plain one.
#[derive(Clone, Copy, Default)]
struct Setting {
    /// The limit of sessions per user, if any.
    limit: Option<NonZeroUsize>,
    /// The service has a registry and the session layer has none.
    layer_without_registry: bool,
}

struct World {
    app: Router,
    clock: MockClock,
}

impl World {
    fn new(setting: Setting) -> Self {
        let clock = common::test_clock();
        let log = CallLog::new();
        for call in STEPS_OF_A_LOGIN {
            log.on(call, before_a_store_call);
        }
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let builder = AuthnService::builder(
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
        .allow_plaintext_factor_secrets();
        let service = match setting.limit {
            Some(limit) => builder.with_max_sessions_per_user(limit),
            None => builder,
        }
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
        let entry = {
            let service = service.clone();
            move |session: AuthSession| async move {
                match service
                    .login_with_password("alice", "default", "Sample2+", &session)
                    .await
                {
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
        let store = Stepped(MemorySessionStore::new().with_clock(Arc::new(clock.clone())));
        let key = axess_core::testing::test_signing_key(46);
        let ends = UnrecordedSessionEnds::insecure();
        let sessions = if setting.layer_without_registry {
            Sessions::without_registry_insecure(store, key, ends).with_clock(clock.clone())
        } else {
            Sessions::new(store, key, registry.clone().handle(), ends).with_clock(clock.clone())
        };
        let app = common::serve_session_only(
            Router::new()
                .route("/begin", get(begin))
                .route("/verify", get(verify))
                .route("/entry", get(entry))
                .route("/step-up", get(step_up))
                .route("/who", get(who)),
            sessions.with_secure(false),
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

/// What a browser submits twice.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// The password of a login that is begun.
    Login,
    /// The password of a step-up of a session that is signed in.
    StepUp,
    /// The combined form, on a session where a login was begun and left.
    Combined,
}

impl Form {
    fn path(self) -> &'static str {
        match self {
            Self::Combined => "/entry",
            Self::Login | Self::StepUp => "/verify",
        }
    }

    /// The cookie of a browser that is about to submit the form.
    fn opened(self, world: &World) -> Option<String> {
        let (begun, mut jar) = world.open("/begin", None);
        assert_eq!(begun, "begun");
        if self == Self::StepUp {
            for (path, answers) in [("/verify", "signed in"), ("/step-up", "begun")] {
                let (answered, cookie) = world.open(path, jar.clone());
                assert_eq!(answered, answers);
                jar = cookie.or(jar);
            }
        }
        jar
    }
}

/// When the second request reads the session.
#[derive(Clone, Copy)]
enum Second {
    /// Before the first goes on from its own reading.
    ReadBefore,
    /// When the first is at the call it is held at.
    ArrivesThen,
}

/// The form is submitted twice. The first request is held before its store
/// call number `held` while the second answers, and answers last. Who the
/// browser is at the end, or `None` when the first makes no such call.
fn who_after(world: &World, form: Form, second: Second, held: usize) -> Option<String> {
    let jar = form.opened(world);
    let first = world.start(form.path(), jar.clone());
    let (there, second) = match second {
        Second::ReadBefore => {
            let second = world.start(form.path(), jar.clone());
            let read = second.run_to(2);
            (first.run_to(held) && read, second)
        }
        Second::ArrivesThen => {
            let there = first.run_to(held);
            (there, world.start(form.path(), jar.clone()))
        }
    };
    let second = second.finish();
    let first = first.finish();
    let who = world.open("/who", first.or(second).or(jar)).0;
    there.then_some(who)
}

/// Every store call of the first request at which the second overtakes it
/// leaves the browser signed in.
fn signs_in(setting: Setting, form: Form, second: Second) {
    let (mut wrong, mut runs) = (Vec::new(), 0);
    for held in 1..=60 {
        let Some(who) = who_after(&World::new(setting), form, second, held) else {
            break;
        };
        runs += 1;
        if who != "alice" {
            wrong.push(held);
        }
    }
    assert!((6..60).contains(&runs), "{runs} orders");
    assert_eq!(wrong, Vec::<usize>::new(), "of {runs} orders");
}

/// The second request reads a session whose stamp is taken and is refused;
/// whatever the order of the two, the browser ends signed in.
#[test]
fn a_login_submitted_again_while_the_first_finishes_signs_in() {
    signs_in(Setting::default(), Form::Login, Second::ArrivesThen);
}

#[test]
fn a_step_up_submitted_again_while_the_first_finishes_stays_signed_in() {
    signs_in(Setting::default(), Form::StepUp, Second::ArrivesThen);
}

/// The refused request registers before it is refused, and that makes room
/// under the limit by ending the session of the request that signs in.
#[test]
fn a_login_submitted_twice_under_a_limit_of_one_signs_in() {
    let setting = Setting {
        limit: NonZeroUsize::new(1),
        ..Setting::default()
    };
    signs_in(setting, Form::Login, Second::ReadBefore);
}

/// Two sessions are allowed, and there are two: the other device's and this
/// login's. The refused request ends the other device's.
#[test]
fn a_login_submitted_twice_ends_no_session_of_another_device() {
    let setting = Setting {
        limit: NonZeroUsize::new(2),
        ..Setting::default()
    };
    let (mut lost, mut runs) = (Vec::new(), 0);
    for held in 1..=60 {
        let world = World::new(setting);
        let begun = Form::Login.opened(&world);
        let (answered, other_device) = world.open("/verify", begun);
        assert_eq!(answered, "signed in");
        world.clock.advance_secs(1);
        if who_after(&world, Form::Login, Second::ReadBefore, held).is_none() {
            break;
        }
        runs += 1;
        if world.open("/who", other_device).0 != "alice" {
            lost.push(held);
        }
    }
    assert!((6..60).contains(&runs), "{runs} orders");
    assert_eq!(lost, Vec::<usize>::new(), "of {runs} orders");
}

/// `login_with_password` clears the session after every refusal, also one
/// that left the session to the other request.
#[test]
fn a_combined_form_submitted_twice_over_a_begun_login_signs_in() {
    signs_in(Setting::default(), Form::Combined, Second::ReadBefore);
}

/// The service moves the entry of a step-up itself, and the second move
/// finds the entry moved.
#[test]
fn a_step_up_submitted_twice_under_a_layer_without_a_registry_stays_signed_in() {
    let setting = Setting {
        layer_without_registry: true,
        ..Setting::default()
    };
    signs_in(setting, Form::StepUp, Second::ReadBefore);
}
