//! One world of a walk: the shared stores as the walk begins, the browser,
//! and the requests, which move one step at a time.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use axess_core::session::SessionKey;
use axess_core::session::store::{Admission, RegisterOutcome, SessionRegistry, SessionStore};
use axess_core::testing::MockClock;
use axess_core::testing::fixtures as common;
use axess_core::{Clock, SignedDuration, Timestamp};
use axum::body::Body;
use axum::http::{HeaderMap, Request, header};
use axum::response::Response;
use tower::ServiceExt;

use crate::doubles::{Gated, Shared};
use crate::ledger::{Ledger, Person};
use crate::site::{Act, Build, Seen, caller, site};
use crate::steps::{At, Grant, Lane};

/// The numbers of the requests outside a walk.
const BEFORE: usize = 8;
const AFTER: usize = 12;

/// Rounds without news after which a request is taken to wait or to be done.
const QUIET: u32 = 3;

/// The browser as a walk begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// A guest, with a stored session.
    Guest,
    /// Alice is signed in.
    Alice,
    /// Bob is signed in.
    Bob,
    /// A guest's session with a login of Alice's begun on it.
    Begun,
    /// Alice's session with a login of hers begun on it.
    BegunOverAlice,
    /// Bob's session with a login of Alice's begun on it.
    BegunOverBob,
    /// Alice's session, asked for a factor.
    StepUp,
    /// A guest's session with a sign-up of Carol's begun on it.
    SigningUp,
}

impl Start {
    fn acts(self) -> &'static [Act] {
        match self {
            Self::Guest => &[Act::Write],
            Self::Alice => &[Act::Enter(Person::Alice)],
            Self::Bob => &[Act::Enter(Person::Bob)],
            Self::Begun => &[Act::Write, Act::Begin],
            Self::BegunOverAlice => &[Act::Enter(Person::Alice), Act::Begin],
            Self::BegunOverBob => &[Act::Enter(Person::Bob), Act::Begin],
            Self::StepUp => &[Act::Enter(Person::Alice), Act::AskStepUp],
            Self::SigningUp => &[Act::Write, Act::SignUp],
        }
    }
}

/// How the calls of a request go wrong, once in an order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    None,
    /// The handler drops the login future where it stands.
    GivenUp,
    /// A call at one of the stores goes as told.
    At(At, Grant),
}

/// The shared stores as every order of a walk begins.
pub struct Opening {
    ledger: Ledger,
    entries: Vec<(Person, SessionKey)>,
    cookie: Option<String>,
    /// The other device of Alice's: its cookie, and its key.
    pub other: Option<(String, SessionKey)>,
    build: Build,
}

fn earlier() -> Timestamp {
    common::start()
}

fn walk_time() -> Timestamp {
    earlier()
        .checked_add(SignedDuration::seconds(60))
        .expect("a minute later")
}

/// The cookie an answer sets: `Some(None)` when it takes the browser's away.
fn set_cookie(headers: &HeaderMap) -> Option<Option<String>> {
    let set = headers.get(header::SET_COOKIE)?.to_str().ok()?;
    let pair = set.split(';').next()?.to_owned();
    let removed = set.contains("Max-Age=0") || pair.ends_with('=');
    Some((!removed).then_some(pair))
}

fn request(cookie: Option<&String>) -> Request<Body> {
    let mut request = Request::get("/");
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    request.body(Body::empty()).expect("a request")
}

/// Serve `act` outside a walk, and keep the cookie.
async fn serve_at_once(
    shared: &Shared,
    build: Build,
    lane: usize,
    act: Act,
    cookie: &mut Option<String>,
) -> Option<(SessionKey, bool)> {
    let gated = Gated {
        shared: shared.clone(),
        lane: Lane::free(),
        caller: caller(lane, act, build),
    };
    let seen = Seen::default();
    let answer = site(&gated, act, build, &seen)
        .oneshot(request(cookie.as_ref()))
        .await
        .expect("an answer");
    if let Some(set) = set_cookie(answer.headers()) {
        *cookie = set;
    }
    *seen.lock().expect("one page looks")
}

impl Opening {
    /// Bring the browser to `start`, after another device of Alice's signed
    /// in when there is one.
    pub async fn new(clock: &MockClock, start: Start, other: bool, build: Build) -> Self {
        clock.set(earlier());
        let shared = Shared::new(clock, Ledger::default());
        let mut other_cookie = None;
        if other {
            let enter = Act::Enter(Person::Alice);
            serve_at_once(&shared, build, BEFORE, enter, &mut other_cookie).await;
        }
        let other = other_cookie.map(|cookie| {
            let key = *shared.ledger().rows.keys().next().expect("a signed-in row");
            (cookie, key)
        });
        let mut cookie = None;
        for (lane, act) in start.acts().iter().enumerate() {
            serve_at_once(&shared, build, BEFORE + 1 + lane, *act, &mut cookie).await;
        }
        let mut entries = Vec::new();
        for person in Person::ALL {
            let held = shared.held(&person.id()).await;
            entries.extend(held.into_iter().map(|key| (person, key)));
        }
        let ledger = shared.ledger().clone();
        Self {
            ledger,
            entries,
            cookie,
            other,
            build,
        }
    }

    async fn restore(&self, clock: &MockClock) -> Shared {
        clock.set(earlier());
        let shared = Shared::new(clock, self.ledger.clone());
        for (key, row) in &self.ledger.rows {
            let Ok(()) = shared.rows.save(key, &row.data, row.ttl).await;
        }
        for (person, key) in &self.entries {
            let admission = Admission::immediate();
            let Ok(entered) = shared.entries.register(&person.id(), key, admission).await;
            assert_eq!(entered, RegisterOutcome::Registered);
        }
        clock.set(walk_time());
        shared
    }

    /// Whether a person may have one session only.
    pub fn one_at_a_time(&self) -> bool {
        self.build.limit.is_some_and(|limit| limit.get() == 1)
    }
}

type Answer = Pin<Box<dyn Future<Output = Response> + Send>>;

enum Phase {
    /// Not sent yet.
    Unsent,
    /// Being served.
    Served(Answer),
    /// Answered, with a cookie the browser has not taken yet, and its
    /// turn among the answers of the walk.
    Arriving(Option<String>, usize),
    /// The browser has the answer.
    Done,
}

struct Sent {
    act: Act,
    /// The line of sessions of the cookie it was sent with.
    line: Line,
    lane: Lane,
    phase: Phase,
}

/// A line of sessions that took each other's place in one browser: the one
/// the walk began with, or the one a stranger's request began.
pub type Line = Option<usize>;

/// The line of a browser that took a cookie out of its turn: an answer given
/// before another one came after it, and its cookie names a session that has
/// moved. No server can tell which answer a browser takes last.
const OUT_OF_TURN: Line = Some(usize::MAX);

/// One step of an order: which request moves, and whether its call goes
/// wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Move {
    pub request: usize,
    pub wrong: bool,
}

pub struct World<'a> {
    opening: &'a Opening,
    pub shared: Shared,
    pub cookie: Option<String>,
    /// The line of the session `cookie` names.
    line: Line,
    requests: Vec<Sent>,
    /// How many answers were given, and for each line of sessions the last
    /// of them that the browser took a cookie from, with that cookie.
    given: usize,
    taken: BTreeMap<Line, (usize, Option<String>)>,
    trouble: Trouble,
    spent: bool,
}

impl<'a> World<'a> {
    pub async fn new(
        clock: &MockClock,
        opening: &'a Opening,
        acts: &[Act],
        trouble: Trouble,
    ) -> Self {
        let sent = |act: &Act| Sent {
            act: *act,
            line: None,
            lane: Lane::on(clock),
            phase: Phase::Unsent,
        };
        let world = Self {
            opening,
            shared: opening.restore(clock).await,
            cookie: opening.cookie.clone(),
            line: None,
            requests: acts.iter().map(sent).collect(),
            given: 0,
            taken: BTreeMap::new(),
            trouble,
            spent: trouble == Trouble::None,
        };
        world.open_private(trouble != Trouble::GivenUp);
        world
    }

    fn open_private(&self, open: bool) {
        for request in &self.requests {
            request.lane.free_private(open);
        }
    }

    /// What the step before last left to do, and what each of its moves is
    /// called.
    pub fn moves(&self) -> Vec<Move> {
        let mut moves = Vec::new();
        for (at, sent) in self.requests.iter().enumerate() {
            let go = Move {
                request: at,
                wrong: false,
            };
            let wrong = Move { wrong: true, ..go };
            let Some((front, _)) = sent.lane.front() else {
                if self.can_move(at) {
                    moves.push(go);
                }
                continue;
            };
            let goes_wrong = !self.spent
                && match self.trouble {
                    Trouble::None => false,
                    Trouble::GivenUp => sent.lane.signing_in(),
                    Trouble::At(place, _) => place == front,
                };
            // No other request can tell when a private call is made, so
            // nothing is lost when the others wait for it.
            if front == At::Private {
                let mut only = vec![go];
                only.extend(goes_wrong.then_some(wrong));
                return only;
            }
            moves.push(go);
            moves.extend(goes_wrong.then_some(wrong));
        }
        moves
    }

    /// Whether the request `at`, no call of which waits, has a move. Of two
    /// requests that ask for the same, the first is sent first.
    fn can_move(&self, at: usize) -> bool {
        match &self.requests[at].phase {
            Phase::Unsent => !self.requests[..at].iter().any(|sent| {
                sent.act == self.requests[at].act && matches!(sent.phase, Phase::Unsent)
            }),
            Phase::Arriving(..) => true,
            Phase::Served(_) | Phase::Done => false,
        }
    }

    /// What `step` does, in words.
    pub fn describe(&self, step: Move) -> &'static str {
        let sent = &self.requests[step.request];
        match (sent.lane.front(), &sent.phase) {
            (Some((_, what)), _) => what,
            (None, Phase::Unsent) => "sent",
            _ => "answer arrives",
        }
    }

    pub async fn make(&mut self, step: Move) {
        let now = self.shared.clock.now();
        let sent = &mut self.requests[step.request];
        if sent.lane.front().is_some() {
            sent.lane.note(&now);
            match (step.wrong, self.trouble) {
                (true, Trouble::GivenUp) => {
                    sent.lane.give_up();
                    self.shared.ledger().given_up.insert(step.request);
                }
                (true, Trouble::At(_, grant)) => sent.lane.grant(grant),
                _ => sent.lane.grant(Grant::Go),
            }
        } else if matches!(sent.phase, Phase::Unsent) {
            self.send(step.request);
        } else if let Phase::Arriving(cookie, turn) =
            std::mem::replace(&mut sent.phase, Phase::Done)
        {
            let line = self.line_of(step.request);
            let later = self.taken.get(&line).filter(|(last, _)| turn < *last);
            let late = later.is_some_and(|(_, last)| *last != cookie);
            if later.is_none() {
                self.taken.insert(line, (turn, cookie.clone()));
            }
            self.line = if late { OUT_OF_TURN } else { line };
            self.cookie = cookie;
            // A login that begins on a session another one made is a later
            // one, and the time says so.
            if self.requests[step.request].act.signs_in() {
                self.shared.clock.advance_secs(1);
            }
        }
        self.settle(step.request).await;
        if step.wrong {
            self.spent = true;
            self.open_private(true);
            self.clear_private().await;
        }
    }

    /// Make `count` moves of the request `at` that follow each other and go
    /// right, as [`make`](Self::make) would one by one: the calls are let
    /// through as they come, so the request runs through them in one go. For
    /// a replay of an order whose moves are known.
    pub async fn make_run(&mut self, at: usize, count: usize) {
        let go = Move {
            request: at,
            wrong: false,
        };
        let sent = &self.requests[at];
        if sent.lane.front().is_none() && matches!(sent.phase, Phase::Arriving(..)) {
            assert_eq!(count, 1, "no move follows the answer of request {}", at + 1);
            self.make(go).await;
            return;
        }
        // The first move is made as any: the request is sent, or the call
        // that waits is let through. The calls after it go on as they come.
        sent.lane.grant_ahead(count - 1);
        self.make(go).await;
        // Two things of one request can wait at once: a task that writes on
        // after the handler gave it up, and the end of the response.
        while self.requests[at].lane.left_ahead() > 0 && self.requests[at].lane.front().is_some() {
            self.requests[at].lane.take_ahead();
            self.make(go).await;
        }
        let sent = &self.requests[at];
        match (sent.lane.left_ahead(), &sent.phase) {
            (0, _) => {}
            (1, Phase::Arriving(..)) => {
                self.requests[at].lane.take_ahead();
                self.make(go).await;
            }
            (left, _) => panic!(
                "the request {} made {left} moves fewer than the order says",
                at + 1
            ),
        }
    }

    /// Let the private calls through that wait where no login is given up
    /// any more.
    async fn clear_private(&mut self) {
        for at in 0..self.requests.len() {
            while let Some((At::Private, _)) = self.requests[at].lane.front() {
                self.requests[at].lane.grant(Grant::Go);
                self.settle(at).await;
            }
        }
    }

    /// How many answers on their way were given before the one of `turn`.
    fn before(&self, turn: usize) -> usize {
        let earlier = |sent: &&Sent| matches!(&sent.phase, Phase::Arriving(_, at) if *at < turn);
        self.requests.iter().filter(earlier).count()
    }

    /// The line of the sessions the request `at` leaves.
    fn line_of(&self, at: usize) -> Line {
        if self.shared.ledger().is_stranger(at) {
            Some(at)
        } else {
            self.requests[at].line
        }
    }

    /// The line of the browser's session, and the keys of every line but it.
    pub fn lines(&self) -> (Line, BTreeMap<Line, BTreeSet<SessionKey>>) {
        let born = self.shared.ledger().born.clone();
        let mut others: BTreeMap<Line, BTreeSet<SessionKey>> = BTreeMap::new();
        for (key, lane) in born {
            let line = (lane < self.requests.len())
                .then(|| self.line_of(lane))
                .flatten();
            if line != self.line {
                others.entry(line).or_default().insert(key);
            }
        }
        (self.line, others)
    }

    fn send(&mut self, at: usize) {
        let line = self.line;
        let sent = &mut self.requests[at];
        sent.line = line;
        let gated = Gated {
            shared: self.shared.clone(),
            lane: sent.lane.clone(),
            caller: caller(at, sent.act, self.opening.build),
        };
        let cookie = self.cookie.as_ref().filter(|_| sent.act.by_browser());
        sent.lane.note(&cookie);
        let request = request(cookie);
        let site = site(&gated, sent.act, self.opening.build, &Seen::default());
        sent.phase = Phase::Served(Box::pin(async move {
            site.oneshot(request).await.expect("an answer")
        }));
    }

    /// Run the request `at` until it waits at its next call or is done, with
    /// every task it left behind. No other request can move meanwhile.
    async fn settle(&mut self, at: usize) {
        let sent = &mut self.requests[at];
        let mut quiet = 0;
        for _ in 0..10_000 {
            let before = sent.lane.stirred();
            if let Phase::Served(answer) = &mut sent.phase
                && let Poll::Ready(answer) = poll_once(answer)
            {
                sent.phase = match set_cookie(answer.headers()) {
                    Some(cookie) if sent.act.by_browser() => {
                        self.given += 1;
                        Phase::Arriving(cookie, self.given)
                    }
                    _ => Phase::Done,
                };
                quiet = 0;
            }
            tokio::task::yield_now().await;
            let rests = sent.lane.front().is_some() || !matches!(sent.phase, Phase::Served(_));
            if rests && sent.lane.stirred() == before {
                quiet += 1;
            } else {
                quiet = 0;
            }
            if quiet == QUIET {
                return;
            }
        }
        panic!("the request {} neither waits nor answers", at + 1);
    }

    /// A digest of everything that decides what can still happen, and what
    /// the statements will read.
    pub async fn digest(&self) -> (u64, u64) {
        let mut digest = DefaultHasher::new();
        self.shared.clock.now().hash(&mut digest);
        (&self.cookie, self.line).hash(&mut digest);
        self.spent.hash(&mut digest);
        for (at, sent) in self.requests.iter().enumerate() {
            let phase = match &sent.phase {
                Phase::Unsent => (0, None, None),
                Phase::Served(_) => (1, None, None),
                Phase::Arriving(cookie, turn) => {
                    let taken = self.taken.get(&self.line_of(at));
                    let later = taken.filter(|(last, _)| turn < last);
                    let later = later.map(|(_, last)| last);
                    (2, cookie.as_ref(), Some((later, self.before(*turn))))
                }
                Phase::Done => (3, None, None),
            };
            (phase, sent.line, sent.lane.digest()).hash(&mut digest);
        }
        let keys = self.shared.ledger().keys.clone();
        self.shared.ledger().digest(&mut digest);
        for person in Person::ALL {
            let user = person.id();
            self.shared.held(&user).await.hash(&mut digest);
            for key in &keys {
                let Ok(current) = self.shared.entries.current_key(&user, key).await;
                current.hash(&mut digest);
            }
        }
        let first = digest.finish();
        digest.write_u8(1);
        (first, digest.finish())
    }

    /// What the live check says of the browser with `cookie`.
    pub async fn look(&self, place: usize, cookie: Option<&String>) -> (SessionKey, bool) {
        let mut cookie = cookie.cloned();
        let lane = AFTER + place;
        let build = self.opening.build;
        let saw = serve_at_once(&self.shared, build, lane, Act::Look, &mut cookie).await;
        saw.expect("the page looked")
    }
}

/// Poll `answer` once. What wakes it is polled for in the next round.
fn poll_once(answer: &mut Answer) -> Poll<Response> {
    answer
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}
