//! The steps of one request. Each call it makes to a store, the registry or
//! the audit log waits here until the scheduler lets it through, whichever
//! task makes it, and what the call answered is noted.

use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Poll, Waker};

use axess_core::Clock;
use axess_core::testing::MockClock;

/// What a call reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum At {
    /// The session store.
    Store,
    /// The session registry.
    Registry,
    /// The audit log, with a row the statements read.
    Audit,
    /// The account of somebody who signs up.
    Account,
    /// Something no other request of the walk reads: it is no point where an
    /// order can differ, only one where a login can be given up.
    Private,
}

/// How a call that was let through goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// It is made and answered.
    Go,
    /// It is not made, and answers an error.
    Refused,
    /// It is made, and answers an error all the same.
    AnswerLost,
    /// The row it names is gone from the store before it is made.
    RowLost,
}

/// A call waiting to be let through.
struct Waiting {
    ticket: u64,
    at: At,
    what: &'static str,
    waker: Option<Waker>,
}

#[derive(Default)]
struct Line {
    /// The clock the request reads, noted with each call let through as the
    /// walk notes it.
    clock: Option<MockClock>,
    /// Every call goes on at once: the requests before and after a walk.
    free: bool,
    /// The private calls go on at once: the login is not given up here.
    private_free: bool,
    waiting: VecDeque<Waiting>,
    granted: Option<(u64, Grant)>,
    /// Calls that go on as they come while none waits, in a replay of steps
    /// that follow each other: each is let through as [`Lane::grant`] lets it
    /// through.
    ahead: usize,
    tickets: u64,
    /// Changes with everything that happens to the request.
    stirred: u64,
    /// The handler is inside the login it may give up.
    signing_in: bool,
    given_up: bool,
    /// What the request was answered so far, which with its own code decides
    /// all it does next.
    seen: DefaultHasher,
}

/// The steps of one request, shared by everything that serves it.
#[derive(Clone, Default)]
pub struct Lane(Arc<Mutex<Line>>);

/// Takes a call out of the line when what made it is dropped.
struct Place<'a> {
    lane: &'a Lane,
    ticket: u64,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        let mut line = self.lane.line();
        let before = line.waiting.len();
        line.waiting.retain(|call| call.ticket != self.ticket);
        if line.waiting.len() != before {
            line.stirred += 1;
        }
    }
}

impl Lane {
    /// The lane of a request of the walk, on `clock`.
    pub fn on(clock: &MockClock) -> Self {
        let lane = Self::default();
        lane.line().clock = Some(clock.clone());
        lane
    }

    /// A request whose calls all go on at once.
    pub fn free() -> Self {
        let lane = Self::default();
        lane.line().free = true;
        lane
    }

    /// Whether the private calls go on at once.
    pub fn free_private(&self, free: bool) {
        self.line().private_free = free;
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.0.lock().expect("no request panicked in its line")
    }

    /// Wait until the scheduler lets this call through.
    pub async fn step(&self, at: At, what: &'static str) -> Grant {
        let ticket = {
            let mut line = self.line();
            if line.free || (line.private_free && at == At::Private) {
                return Grant::Go;
            }
            // One that comes while another waits takes its place behind it.
            if line.ahead > 0 && line.waiting.is_empty() {
                line.ahead -= 1;
                line.stirred += 1;
                if let Some(clock) = &line.clock {
                    clock.now().hash(&mut line.seen);
                }
                what.hash(&mut line.seen);
                return Grant::Go;
            }
            line.tickets += 1;
            line.stirred += 1;
            let ticket = line.tickets;
            line.waiting.push_back(Waiting {
                ticket,
                at,
                what,
                waker: None,
            });
            ticket
        };
        let place = Place { lane: self, ticket };
        let grant = poll_fn(|cx| {
            let mut line = self.line();
            if let Some((_, grant)) = line.granted.take_if(|granted| granted.0 == ticket) {
                line.stirred += 1;
                return Poll::Ready(grant);
            }
            if let Some(call) = line.waiting.iter_mut().find(|call| call.ticket == ticket) {
                call.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
        .await;
        drop(place);
        grant
    }

    /// Note what a call was answered.
    pub fn note(&self, answer: &impl Hash) {
        answer.hash(&mut self.line().seen);
    }

    /// The call that waits first, if one does.
    pub fn front(&self) -> Option<(At, &'static str)> {
        self.line().waiting.front().map(|call| (call.at, call.what))
    }

    /// Let the first waiting call through.
    pub fn grant(&self, grant: Grant) {
        let mut line = self.line();
        let call = line.waiting.pop_front().expect("a call waits");
        assert!(line.granted.is_none(), "the call before was made");
        line.granted = Some((call.ticket, grant));
        line.stirred += 1;
        call.what.hash(&mut line.seen);
        if let Some(waker) = call.waker {
            waker.wake();
        }
    }

    /// Let the next `count` calls through as they come, each as
    /// [`grant`](Self::grant) with [`Grant::Go`] would, the time noted with
    /// each as the walk notes it: a replay of the steps of one request that
    /// follow each other, in one go.
    pub fn grant_ahead(&self, count: usize) {
        self.line().ahead += count;
    }

    /// How many of the calls let through ahead have not come.
    pub fn left_ahead(&self) -> usize {
        self.line().ahead
    }

    /// Take back one call let through ahead: the move it stood for is the
    /// answer's arrival, which is no call, or that of a call that waits
    /// already.
    pub fn take_ahead(&self) {
        let mut line = self.line();
        line.ahead = line
            .ahead
            .checked_sub(1)
            .expect("a call was let through ahead");
    }

    /// Whether the handler is inside a login it can give up.
    pub fn signing_in(&self) -> bool {
        self.line().signing_in
    }

    /// Have the handler drop its login where it stands.
    pub fn give_up(&self) {
        let mut line = self.line();
        line.given_up = true;
        line.stirred += 1;
        "given up".hash(&mut line.seen);
    }

    /// `login`, or `None` when it was given up.
    pub async fn unless_given_up<T>(&self, login: impl Future<Output = T>) -> Option<T> {
        self.line().signing_in = true;
        let mut login = Box::pin(login);
        let outcome = poll_fn(|cx| {
            if self.line().given_up {
                return Poll::Ready(None);
            }
            login.as_mut().poll(cx).map(Some)
        })
        .await;
        drop(login);
        self.line().signing_in = false;
        outcome
    }

    /// A number that changes with everything that happens to the request.
    pub fn stirred(&self) -> u64 {
        self.line().stirred
    }

    /// A digest of what the request saw so far and of where it waits.
    pub fn digest(&self) -> u64 {
        let line = self.line();
        let mut digest = line.seen.clone();
        line.given_up.hash(&mut digest);
        for call in &line.waiting {
            (call.at, call.what).hash(&mut digest);
        }
        digest.finish()
    }
}
