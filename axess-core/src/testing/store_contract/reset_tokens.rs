//! The conformance check of [`IdentityPasswordReset`]: a reset link works
//! once, and one user holds no more live links than the limit, also when
//! requests race.
//!
//! Both rules are a read followed by a write. A database that lets two
//! transactions read before either writes (PostgreSQL at its default READ
//! COMMITTED, for one) breaks them although each half is right and both are
//! in one transaction.

use std::sync::Arc;

use axess_clock::{SignedDuration, Timestamp};

use super::factor_swap::assert_runtime_can_race;
use crate::authn::ids::UserId;
use crate::authn::store::IdentityPasswordReset;

/// How many calls race in each round of
/// [`assert_reset_token_contract`].
const RACING_CALLS: usize = 16;

/// How many rounds each race gets.
const RACE_ROUNDS: usize = 4;

/// The live tokens the check allows its user.
const LIMIT: usize = 3;

/// A stand-in for a token's digest: the same width, another one per `n`.
fn digest(n: usize) -> String {
    format!("{n:064x}")
}

/// Exercise the reset-token verbs of an identity store and panic with a
/// message naming the broken rule. `user` is a user the store takes reset
/// tokens for. The check spends the tokens it stores, so give it a user made
/// for the test, who holds none.
///
/// - a token that was never stored, and one whose time has come, answer
///   `false` and spend nothing;
/// - `check_reset_token` answers `true` for a live token and leaves it;
/// - a full user is refused another token, a token already held is not
///   refused, and an expired one makes room;
/// - `verify_reset_token` answers `true` once, and takes the user's other
///   tokens with it;
/// - of 16 calls storing different tokens at once, as many answer `true` as
///   the limit allows;
/// - of 16 calls spending one token at once, exactly one answers `true`.
///
/// A call that lost a race answers `false` and not an error: the service
/// reads an error as a failed reset, and the person holds a good link.
///
/// The races need real parallelism, so the check must run on a multi-thread
/// runtime with at least two workers
/// (`#[tokio::test(flavor = "multi_thread", worker_threads = 4)]`). Run it
/// against the store as production opens it: a pool of one connection cannot
/// race itself and passes whatever the statement.
///
/// # Panics
///
/// On the first rule the store breaks, on a store error, and on a runtime
/// that cannot run the races.
pub async fn assert_reset_token_contract<S: IdentityPasswordReset>(store: Arc<S>, user: &UserId) {
    assert_runtime_can_race();
    let now = Timestamp::from_unix_seconds(1_800_000_000).expect("a valid instant");
    assert_sequential_rules(store.as_ref(), user, now).await;
    for round in 0..RACE_ROUNDS {
        assert_the_limit_holds(&store, user, now, round).await;
        assert_one_call_spends_the_token(&store, user, now, round).await;
    }
}

fn seconds_after(now: Timestamp, seconds: i64) -> Timestamp {
    now.checked_add(SignedDuration::seconds(seconds))
        .expect("a valid instant")
}

async fn keep<S: IdentityPasswordReset>(
    store: &S,
    user: &UserId,
    token: usize,
    expires_at: Timestamp,
    now: Timestamp,
) -> bool {
    store
        .store_reset_token(user, &digest(token), expires_at, now, LIMIT)
        .await
        .expect("store_reset_token errored")
}

async fn check<S: IdentityPasswordReset>(
    store: &S,
    user: &UserId,
    token: usize,
    now: Timestamp,
) -> bool {
    store
        .check_reset_token(user, &digest(token), now)
        .await
        .expect("check_reset_token errored")
}

async fn spend<S: IdentityPasswordReset>(
    store: &S,
    user: &UserId,
    token: usize,
    now: Timestamp,
) -> bool {
    store
        .verify_reset_token(user, &digest(token), now)
        .await
        .expect("verify_reset_token errored")
}

/// The rules one request after another can show.
async fn assert_sequential_rules<S: IdentityPasswordReset>(
    store: &S,
    user: &UserId,
    now: Timestamp,
) {
    let soon = seconds_after(now, 60);
    let later = seconds_after(now, 600);
    assert!(
        !check(store, user, 1, now).await && !spend(store, user, 1, now).await,
        "a token that was never stored must answer false"
    );
    assert!(
        keep(store, user, 1, soon, now).await,
        "a user without tokens must be given one"
    );
    assert!(
        keep(store, user, 2, later, now).await && keep(store, user, 3, later, now).await,
        "a user under the limit must be given a token"
    );
    assert!(
        !keep(store, user, 4, later, now).await,
        "a user whose live tokens are full must be refused another"
    );
    assert!(
        keep(store, user, 2, later, now).await,
        "a token already held must answer true"
    );
    assert!(
        !spend(store, user, 4, now).await,
        "a refused token must not have been stored"
    );
    assert!(
        check(store, user, 1, now).await && check(store, user, 1, now).await,
        "a live token must check, and the check must leave it"
    );
    assert!(
        !check(store, user, 1, soon).await && !spend(store, user, 1, soon).await,
        "a token must be dead at the instant it expires"
    );
    assert!(
        keep(store, user, 4, later, soon).await,
        "an expired token must make room for another"
    );
    assert!(
        spend(store, user, 2, soon).await,
        "a live token must be spent, whatever failed before it"
    );
    for token in 1..=4 {
        assert!(
            !check(store, user, token, soon).await && !spend(store, user, token, soon).await,
            "a spent token must take every token of the user with it"
        );
    }
}

/// Of many different tokens stored at once, the limit's number are.
async fn assert_the_limit_holds<S: IdentityPasswordReset>(
    store: &Arc<S>,
    user: &UserId,
    now: Timestamp,
    round: usize,
) {
    let expires_at = seconds_after(now, 600);
    let stored = race(|token| {
        let (store, user) = (store.clone(), *user);
        async move { keep(store.as_ref(), &user, token, expires_at, now).await }
    })
    .await;
    assert_eq!(
        stored, LIMIT,
        "round {round}: {RACING_CALLS} requests at once stored {stored} tokens under a limit \
         of {LIMIT}: counting and inserting must be one step"
    );
}

/// Of many requests with one token at once, one spends it. The race before
/// this one left the user full of tokens; the first spend empties the user.
async fn assert_one_call_spends_the_token<S: IdentityPasswordReset>(
    store: &Arc<S>,
    user: &UserId,
    now: Timestamp,
    round: usize,
) {
    let mut held = Vec::new();
    for token in 0..RACING_CALLS {
        if check(store.as_ref(), user, token, now).await {
            held.push(token);
        }
    }
    let token = *held.first().expect("the race before stored tokens");
    let spent = race(|_| {
        let (store, user) = (store.clone(), *user);
        async move { spend(store.as_ref(), &user, token, now).await }
    })
    .await;
    assert_eq!(
        spent, 1,
        "round {round}: one reset token was accepted {spent} times by {RACING_CALLS} requests \
         at once: finding it and deleting it must be one step"
    );
}

/// Run `call` on [`RACING_CALLS`] tasks that start together, and count the
/// ones that answered `true`.
async fn race<C, A>(call: C) -> usize
where
    C: Fn(usize) -> A,
    A: Future<Output = bool> + Send + 'static,
{
    let start = Arc::new(tokio::sync::Barrier::new(RACING_CALLS));
    let mut calls = tokio::task::JoinSet::new();
    for n in 0..RACING_CALLS {
        let (start, call) = (start.clone(), call(n));
        calls.spawn(async move {
            start.wait().await;
            call.await
        });
    }
    let answers = calls.join_all().await;
    answers.into_iter().filter(|answer| *answer).count()
}

#[cfg(test)]
mod tests;
