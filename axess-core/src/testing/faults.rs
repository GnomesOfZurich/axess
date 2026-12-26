//! Runs a scenario once for each session store and registry call it makes,
//! with that call failing.
//!
//! Most outage tests fail everything at once. A real outage starts and ends
//! in the middle of a request, so [`every_fault`] first runs the scenario
//! with every call answered and counts the calls, then runs it again for
//! each of them, failing that one and no other.
//!
//! ```rust,no_run
//! # async fn build(_: axess_core::testing::faults::Faults) -> String { String::new() }
//! # async fn send(_: &str, _: &str) -> String { String::new() }
//! use axess_core::testing::faults::{FaultKind, every_fault};
//!
//! # async fn test() {
//! let sweep = every_fault(&FaultKind::ANSWERED, |faults| async move {
//!     // Build on `StoreDouble::over(..).before(faults.store_hook())` and
//!     // `RegistryDouble::over(..).before(faults.registry_hook())`.
//!     let app = build(faults.clone()).await;
//!     send("login", &app).await;
//!     // Only the calls made in here are failed.
//!     faults.during(send("account", &app)).await;
//!     send("whoami", &app).await
//! })
//! .await;
//! assert_eq!(sweep.healthy, "alice");
//! for (fault, outcome) in &sweep.failed {
//!     assert_eq!(outcome, "alice", "{fault:?}");
//! }
//! # }
//! ```

use crate::locked::lock;
use crate::session::store::MemorySessionRegistry;
use crate::testing::registry_double::{RegistryCall, RegistryOp, Step};
use crate::testing::store_double::{StoreOp, StoreStep};
use std::future::{Future, Ready, ready};
use std::sync::{Arc, Mutex};

/// How a call fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultKind {
    /// It is answered with an error and never lands.
    Refused,
    /// It lands, and its answer is an error. Only store calls fail in this
    /// way: the registry double has no such step, so a registration that
    /// landed and lost its answer is not covered.
    AnswerLost,
    /// It is never answered. The scenario needs a time limit of its own.
    Hangs,
}

impl FaultKind {
    /// The kinds that answer, so that every run ends by itself.
    pub const ANSWERED: [Self; 2] = [Self::Refused, Self::AnswerLost];
}

/// One call a scenario made while it was watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Call {
    /// A call on the session store.
    Store(StoreOp),
    /// A call on the session registry.
    Registry(RegistryOp),
}

/// The call that failed in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fault {
    /// Its place among the watched calls, from 0.
    pub at: usize,
    /// The call.
    pub call: Call,
    /// How it failed.
    pub kind: FaultKind,
}

/// What a scenario answered with every call served, and with each one failed.
#[derive(Debug, Clone)]
pub struct Sweep<T> {
    /// The answer with every call served.
    pub healthy: T,
    /// The answer for each failed call.
    pub failed: Vec<(Fault, T)>,
}

#[derive(Default)]
struct State {
    watching: bool,
    calls: Vec<Call>,
    fail: Option<(usize, FaultKind)>,
}

/// The fault of one run. Its hooks go on the doubles, and
/// [`during`](Self::during) marks the requests whose calls may fail.
#[derive(Clone, Default)]
pub struct Faults(Arc<Mutex<State>>);

impl std::fmt::Debug for Faults {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Faults").finish_non_exhaustive()
    }
}

impl Faults {
    /// The hook for [`StoreDouble::before`](crate::testing::store_double::StoreDouble::before).
    pub fn store_hook(&self) -> impl Fn(StoreOp) -> Ready<StoreStep> + Send + Sync + 'static {
        let faults = self.clone();
        move |op| {
            ready(match faults.meet(Call::Store(op)) {
                None => StoreStep::Forward,
                Some(FaultKind::Refused) => StoreStep::Fail("refused"),
                Some(FaultKind::AnswerLost) => StoreStep::FailAfter("answer lost"),
                Some(FaultKind::Hangs) => StoreStep::Hang,
            })
        }
    }

    /// The hook for [`RegistryDouble::before`](crate::testing::registry_double::RegistryDouble::before).
    pub fn registry_hook(
        &self,
    ) -> impl Fn(RegistryCall, MemorySessionRegistry) -> Ready<Step> + Send + Sync + 'static {
        let faults = self.clone();
        move |call, _| {
            ready(match faults.meet(Call::Registry(call.op())) {
                None => Step::Forward,
                Some(FaultKind::Refused) => Step::Fail("refused"),
                Some(FaultKind::Hangs) => Step::Hang,
                // `every_fault` arms no lost answer on a registry call, as the
                // double has no such step; one would be played as a refusal.
                Some(FaultKind::AnswerLost) => {
                    unreachable!("a registry call has no lost answer to play")
                }
            })
        }
    }

    /// Run `request` with its calls counted, and the chosen one failed.
    pub async fn during<R: Future>(&self, request: R) -> R::Output {
        lock(&self.0).watching = true;
        let answer = request.await;
        lock(&self.0).watching = false;
        answer
    }

    fn meet(&self, call: Call) -> Option<FaultKind> {
        let mut state = lock(&self.0);
        if !state.watching {
            return None;
        }
        let at = state.calls.len();
        state.calls.push(call);
        state.fail.and_then(|(n, kind)| (n == at).then_some(kind))
    }
}

/// Run `scenario` with every call served, then once for each call it made
/// [`during`](Faults::during) its watched part and each of `kinds`, with that
/// call failed.
///
/// # Panics
///
/// When the scenario does not make the same calls up to the failed one, or
/// when none of its calls can fail in one of `kinds`. The latter is a
/// scenario that tests nothing: no hook is on a double, or
/// [`during`](Faults::during) is missing. With one of two hooks missing the
/// other's calls still fail, so assert that [`Sweep::failed`] holds a
/// [`Call`] of each kind you mean to fail.
pub async fn every_fault<T, F, Fut>(kinds: &[FaultKind], scenario: F) -> Sweep<T>
where
    F: Fn(Faults) -> Fut,
    Fut: Future<Output = T>,
{
    let watched = Faults::default();
    let healthy = scenario(watched.clone()).await;
    let calls = std::mem::take(&mut lock(&watched.0).calls);
    let mut failed = Vec::new();
    for (at, &call) in calls.iter().enumerate() {
        for &kind in kinds {
            if kind == FaultKind::AnswerLost && matches!(call, Call::Registry(_)) {
                continue;
            }
            let faults = Faults::default();
            lock(&faults.0).fail = Some((at, kind));
            let outcome = scenario(faults.clone()).await;
            assert!(
                lock(&faults.0).calls.starts_with(&calls[..=at]),
                "the scenario did not repeat: it takes a clock or random source of its own"
            );
            failed.push((Fault { at, call, kind }, outcome));
        }
    }
    assert!(
        !failed.is_empty(),
        "nothing was failed: the watched part made no call that can fail in these ways"
    );
    Sweep { healthy, failed }
}

#[cfg(test)]
mod tests;
