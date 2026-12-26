//! Runs two requests at once in every order of their session store calls.
//!
//! "At the same moment" is made exact: each request stops before every store
//! call, one of the two is let go on, and only once it has stopped again or
//! finished is the next one chosen. [`every_order`] runs a scenario once for
//! each sequence of choices, so a race is a list of ordinary, repeatable
//! runs, with no sleeps and no luck.
//!
//! ```rust,no_run
//! # async fn build(_: axess_core::testing::orders::Turns) -> String { String::new() }
//! # async fn send(_: &str, _: String) -> String { String::new() }
//! use axess_core::testing::orders::every_order;
//!
//! # async fn test() {
//! let runs = every_order(|turns| async move {
//!     // Build the application on `StoreDouble::over(store).before(turns.hook())`.
//!     let app = build(turns.clone()).await;
//!     // What runs outside `race` runs straight through.
//!     // Each request owns what it uses.
//!     turns
//!         .race(send("callback", app.clone()), send("login", app.clone()))
//!         .await;
//!     send("whoami", app).await
//! })
//! .await;
//! for run in &runs {
//!     assert_ne!(run.outcome, "signed in as somebody else", "{run}");
//! }
//! # }
//! ```
//!
//! Limits: only store calls are stopping points, so what happens between two
//! of them is one step. The number of orders grows fast: two requests of
//! three calls each have 20, of five calls each 252. A scenario must be the
//! same on every run, so it takes its clock and its random source from the
//! test.
//!
//! Each store call must belong to one of the two requests, also when a task
//! makes it that the request spawned. [`every_order`] panics on a call that
//! has no place in the order: two of one request at once, one of a task that
//! outlives its request, and one of a task from before the race, such as the
//! application's own sweep, which has to be off. A request that is dropped
//! while it is stopped at a call is refused too; let one that is dropped
//! elsewhere wait a little after the drop, for the store calls that finish
//! it. One case goes unnoticed: a task from before the race that spawns
//! another, whose call counts as the moving request's.

use crate::locked::lock;
use crate::testing::store_double::{StoreOp, StoreStep};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

/// More orders than this means the scenario races too much at once.
const MOST_ORDERS: usize = 20_000;

/// How long a released request may take to its next stop. It is reached only
/// when the request waits for something the stopped one holds.
const STUCK: Duration = Duration::from_secs(30);

/// How often the runtime is let run on after a request has moved, so that
/// one that did not wait for its own store call shows it.
const SETTLE: usize = 64;

/// Which of the two requests moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Racer {
    /// The first request given to [`Turns::race`].
    A,
    /// The second.
    B,
}

/// One run of a scenario: the order the store calls were let through in, and
/// what the scenario answered.
#[derive(Debug, Clone)]
pub struct Run<T> {
    /// The store calls, in the order they landed.
    pub order: Vec<(Racer, StoreOp)>,
    /// The scenario's answer.
    pub outcome: T,
}

impl<T: std::fmt::Debug> std::fmt::Display for Run<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (racer, op) in &self.order {
            write!(f, "{racer:?}:{op:?} ")?;
        }
        write!(f, "=> {:?}", self.outcome)
    }
}

/// Who runs the current task. A task spawned from it carries no mark: whose
/// it is follows from the step it was spawned in.
#[derive(Debug, Clone, Copy)]
enum Mark {
    Scenario,
    Racer(Racer),
}

tokio::task_local! {
    static MARK: Mark;
}

struct Stop {
    op: StoreOp,
    go: oneshot::Sender<()>,
}

#[derive(Default)]
struct State {
    /// Set while a race runs.
    stops: Option<mpsc::UnboundedSender<Stop>>,
    /// The racer that moves.
    running: Option<Racer>,
    /// The racers that wait at a store call.
    stopped: Vec<Racer>,
    /// Whose step began at which task id, or `None` where one ended.
    steps: Vec<(u64, Option<Racer>)>,
    planned: Vec<Racer>,
    /// Each point where both could move.
    taken: Vec<Choice>,
    order: Vec<(Racer, StoreOp)>,
    /// Why the order recorded is not the order that ran.
    broken: Option<&'static str>,
}

impl State {
    /// The request in whose step the current task was spawned.
    fn spawner(&self) -> Option<Racer> {
        let id = number(tokio::task::try_id()?);
        let (_, racer) = self.steps.iter().rev().find(|(from, _)| *from <= id)?;
        *racer
    }

    /// Keeps the first reason only.
    fn refuse(&mut self, why: &'static str) {
        self.broken.get_or_insert(why);
    }
}

#[derive(Clone, Copy)]
struct Choice {
    pick: Racer,
    /// How many store calls had been let through before it.
    after: usize,
}

/// The schedule of one run of [`every_order`], which makes it. Its [`hook`](Self::hook) goes on the store
/// double, its [`race`](Self::race) runs the two requests.
#[derive(Clone)]
pub struct Turns(Arc<Mutex<State>>);

impl std::fmt::Debug for Turns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Turns").finish_non_exhaustive()
    }
}

impl Turns {
    /// The hook for [`StoreDouble::before`](crate::testing::store_double::StoreDouble::before):
    /// a call made during the race waits for its turn, any other goes on.
    pub fn hook(
        &self,
    ) -> impl Fn(StoreOp) -> std::pin::Pin<Box<dyn Future<Output = StoreStep> + Send>>
    + Send
    + Sync
    + 'static {
        let turns = self.clone();
        move |op| {
            let turn = turns.stop(op);
            Box::pin(async move {
                if let Some(turn) = turn {
                    // An error is a scheduler that has gone: go on.
                    let _ = turn.await;
                }
                StoreStep::Forward
            })
        }
    }

    /// Stops a racer's call, and answers what it waits for. Any other call
    /// goes on.
    fn stop(&self, op: StoreOp) -> Option<oneshot::Receiver<()>> {
        let mark = MARK.try_with(|mark| *mark).ok();
        let mut state = lock(&self.0);
        let racer = match mark {
            Some(Mark::Racer(racer)) => Some(racer),
            Some(Mark::Scenario) => None,
            None => state.spawner(),
        };
        let Some(stops) = state.stops.clone() else {
            if racer.is_some() {
                state.refuse("a request left one to a task that made it after the race");
            }
            return None;
        };
        let Some(racer) = racer else {
            state.refuse("one was made during the race by neither request");
            return None;
        };
        if state.running != Some(racer) {
            state.refuse("a request made one while the other moved");
            return None;
        }
        if state.stopped.contains(&racer) {
            state.refuse("a request made one while another of its own was stopped");
            return None;
        }
        state.stopped.push(racer);
        let (go, turn) = oneshot::channel();
        stops.send(Stop { op, go }).ok()?;
        Some(turn)
    }

    /// Run `a` and `b` at once, their store calls in this run's order.
    ///
    /// # Panics
    ///
    /// When the runtime has several threads, whose orders would not repeat,
    /// when a request panics, when another race is running, or when a
    /// released request neither stops nor finishes within 30 seconds, as one
    /// that waits for something the stopped one holds.
    pub async fn race<A, B>(&self, a: A, b: B) -> (A::Output, B::Output)
    where
        A: Future + Send + 'static,
        B: Future + Send + 'static,
        A::Output: Send + 'static,
        B::Output: Send + 'static,
    {
        assert_eq!(
            Handle::current().runtime_flavor(),
            RuntimeFlavor::CurrentThread,
            "a race runs on a runtime of one thread"
        );
        let first = next_id();
        assert!(first < next_id(), "tokio no longer counts its tasks");
        let (tx, mut stops) = mpsc::unbounded_channel();
        {
            let mut state = lock(&self.0);
            assert!(state.stops.is_none(), "one race at a time");
            state.stops = Some(tx);
        }
        let mut a = Lane::new(Racer::A, a);
        self.advance(&mut a, &mut stops).await;
        let mut b = Lane::new(Racer::B, b);
        self.advance(&mut b, &mut stops).await;
        loop {
            let racer = match (&a.at, &b.at) {
                (None, None) => break,
                (Some(_), None) => Racer::A,
                (None, Some(_)) => Racer::B,
                (Some(_), Some(_)) => self.choose(),
            };
            match racer {
                Racer::A => {
                    self.release(a.at.take(), racer);
                    self.advance(&mut a, &mut stops).await;
                }
                Racer::B => {
                    self.release(b.at.take(), racer);
                    self.advance(&mut b, &mut stops).await;
                }
            }
        }
        lock(&self.0).stops = None;
        match (a.answer, b.answer) {
            (Some(a), Some(b)) => (a, b),
            _ => unreachable!("a request that is not stopped has finished"),
        }
    }

    fn release(&self, stop: Option<Stop>, racer: Racer) {
        let Some(stop) = stop else { return };
        let mut state = lock(&self.0);
        state.order.push((racer, stop.op));
        state.stopped.retain(|waiting| *waiting != racer);
        if stop.go.send(()).is_err() {
            state.refuse("a request gave one up while it was stopped");
        }
    }

    /// Lets the request move to its next stop or its answer.
    async fn advance<T>(&self, lane: &mut Lane<T>, stops: &mut mpsc::UnboundedReceiver<Stop>) {
        self.step(Some(lane.racer));
        lane.at = next(stops, &mut lane.request, &mut lane.answer).await;
        for _ in 0..SETTLE {
            tokio::task::yield_now().await;
        }
        self.step(None);
        let mut state = lock(&self.0);
        // A call without its request, stopped or already in the queue.
        let calls = state.stopped.contains(&lane.racer);
        if calls && lane.request.is_finished() {
            state.refuse("a request answered and left one to a task");
        }
    }

    /// Begins the step of `racer`, or ends the one that runs.
    fn step(&self, racer: Option<Racer>) {
        let from = next_id();
        let mut state = lock(&self.0);
        state.running = racer;
        state.steps.push((from, racer));
    }

    fn choose(&self) -> Racer {
        let mut state = lock(&self.0);
        let planned = state.planned.get(state.taken.len()).copied();
        let pick = planned.unwrap_or(Racer::A);
        let after = state.order.len();
        state.taken.push(Choice { pick, after });
        pick
    }
}

/// One of the two requests.
struct Lane<T> {
    racer: Racer,
    request: JoinHandle<T>,
    /// Where it is stopped; `None` once it has answered.
    at: Option<Stop>,
    answer: Option<T>,
}

impl<T: Send + 'static> Lane<T> {
    fn new(racer: Racer, request: impl Future<Output = T> + Send + 'static) -> Self {
        Self {
            racer,
            request: tokio::spawn(MARK.scope(Mark::Racer(racer), request)),
            at: None,
            answer: None,
        }
    }
}

/// The id of a task spawned now. One spawned later has a greater id: tokio
/// counts them, and [`race`](Turns::race) makes sure that it still does.
fn next_id() -> u64 {
    number(tokio::spawn(async {}).id())
}

fn number(id: tokio::task::Id) -> u64 {
    id.to_string().parse().expect("tokio numbers its tasks")
}

/// The next stop of the running request, or `None` once it has finished.
async fn next<T>(
    stops: &mut mpsc::UnboundedReceiver<Stop>,
    request: &mut JoinHandle<T>,
    done: &mut Option<T>,
) -> Option<Stop> {
    let moved = tokio::time::timeout(STUCK, async {
        tokio::select! {
            biased;
            stop = stops.recv() => Ok(stop),
            answer = request => Err(answer),
        }
    })
    .await;
    match moved {
        Ok(Ok(stop)) => stop,
        Ok(Err(Ok(answer))) => {
            *done = Some(answer);
            None
        }
        Ok(Err(Err(panicked))) => std::panic::resume_unwind(panicked.into_panic()),
        Err(_) => panic!("the released request neither stopped nor finished within {STUCK:?}"),
    }
}

/// Run `scenario` once for every order of the store calls its
/// [`race`](Turns::race) makes, and answer every run.
///
/// # Panics
///
/// When a scenario has more than 20,000 orders, when it is seen not to repeat,
/// when a request's store calls have no place in the order (see the
/// [module](self)), or when the two requests never both had a store call to
/// make. That last one is a scenario that tests nothing: its
/// [`hook`](Turns::hook) is not on the store, or a request ends before it
/// reaches the store.
pub async fn every_order<T, F, Fut>(scenario: F) -> Vec<Run<T>>
where
    F: Fn(Turns) -> Fut,
    Fut: Future<Output = T>,
{
    let mut runs: Vec<Run<T>> = Vec::new();
    let mut planned: Vec<Racer> = Vec::new();
    let mut same_until = 0;
    loop {
        let turns = Turns(Arc::new(Mutex::new(State {
            planned: planned.clone(),
            ..State::default()
        })));
        let run = turns.clone();
        let outcome = MARK
            .scope(Mark::Scenario, async { scenario(run).await })
            .await;
        let State {
            order,
            mut taken,
            broken,
            ..
        } = std::mem::take(&mut *lock(&turns.0));
        if let Some(why) = broken {
            panic!("the order of the store calls is not known: {why}");
        }
        let before = runs.last().map_or(&[][..], |run| &run.order[..same_until]);
        assert!(
            taken.len() >= planned.len() && order.starts_with(before),
            "the scenario did not repeat: it takes a clock or random source of its own"
        );
        runs.push(Run { order, outcome });
        assert!(
            runs.len() <= MOST_ORDERS,
            "more than {MOST_ORDERS} orders: race fewer store calls"
        );
        // The last choice not yet exhausted is the next one to change.
        while taken.last().is_some_and(|choice| choice.pick == Racer::B) {
            taken.pop();
        }
        let Some(last) = taken.last_mut() else {
            break;
        };
        last.pick = Racer::B;
        same_until = last.after;
        planned = taken.into_iter().map(|choice| choice.pick).collect();
    }
    assert!(
        runs.len() > 1,
        "nothing was raced: the two requests never both had a store call to make"
    );
    runs
}

#[cfg(test)]
mod tests;
