//! What [`moved_to`] answers when the session moves between its two reads.

use super::moved_to;
use std::cell::{Cell, RefCell};

/// Follow a record that names each of `targets` in turn, one a read and the
/// last one from then on, while `live` alone is held. The answer, and how
/// often the record was read.
async fn follow(targets: &[&str], live: &str) -> (Option<String>, usize) {
    let reads = Cell::new(0);
    let asked = RefCell::new(Vec::new());
    let answer = moved_to(
        || {
            let n = reads.get();
            reads.set(n + 1);
            let target = targets.get(n).or(targets.last()).map(|t| t.to_string());
            async move { Ok::<_, ()>(target) }
        },
        |target| {
            asked.borrow_mut().push(target.clone());
            async move { Ok(target == live) }
        },
    )
    .await
    .expect("neither read fails");
    (answer, reads.get())
}

/// The record named `k1` when it was read, and the session had moved on to
/// `k2` by the time `k1` was looked up.
#[tokio::test]
async fn a_session_that_moves_between_the_reads_is_found() {
    assert_eq!(follow(&["k1", "k2"], "k2").await.0.as_deref(), Some("k2"));
    let twice = follow(&["k1", "k2", "k3"], "k3").await;
    assert_eq!(twice.0.as_deref(), Some("k3"));
}

/// A record that still names the member found gone leads nowhere, and is read
/// once more to know it. A key with no record is asked for once.
#[tokio::test]
async fn a_session_that_ended_is_not_found() {
    assert_eq!(follow(&["k1"], "none").await, (None, 2));
    assert_eq!(follow(&[], "none").await, (None, 1));
}
