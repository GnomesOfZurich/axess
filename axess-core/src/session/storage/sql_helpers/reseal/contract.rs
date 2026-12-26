//! What `reseal_earlier_rows` does for the rows of a SQL session store, run
//! against each engine.

use super::PAGE;
use crate::session::crypto::{BoundFormat, SessionCrypto};
use crate::session::data::SessionData;
use crate::session::id::{SessionId, SessionKey};
use crate::session::storage::row_reseal::RowResealReport;
use crate::session::storage::session_codec::SqlStoreError;
use crate::session::store::SessionStore;
use axess_rng::SystemRng;

/// The key the stores under test seal with.
pub(crate) const KEY: [u8; 32] = crate::testing::test_key(0x31);
/// The key they keep as the previous one.
const PREVIOUS: [u8; 32] = crate::testing::test_key(0x32);

/// The crypto of the stores under test: rotated from [`PREVIOUS`] to [`KEY`].
pub(crate) fn crypto() -> SessionCrypto {
    SessionCrypto::new(KEY).with_previous_key(PREVIOUS)
}

/// An engine's store and the two raw statements the contract needs of it.
pub(crate) trait Rows: SessionStore<Error = SqlStoreError> {
    /// Insert a row as it is given.
    async fn plant(&self, id: &str, binary: Option<Vec<u8>>, expires_at: i64);
    /// Every row's id, binary column and expiry, in the order of the ids.
    async fn rows(&self) -> Vec<(String, Option<Vec<u8>>, i64)>;
    /// The store's `reseal_earlier_rows`.
    async fn sweep(&self) -> Result<RowResealReport, SqlStoreError>;
}

fn new_key() -> SessionKey {
    SessionKey::of(&SessionId::new(&SystemRng))
}

fn session(role: &str) -> SessionData {
    SessionData {
        custom: serde_json::json!({ "role": role }),
        ..SessionData::default()
    }
}

/// `role`'s session for `key`, as the release before 0.21 sealed it under
/// `sealing`.
fn sealed_by_0_20(sealing: [u8; 32], key: &SessionKey, role: &str) -> Vec<u8> {
    SessionCrypto::new(sealing)
        .seal_bound_as_earlier_release(
            BoundFormat::SESSION,
            key.as_bytes(),
            &rmp_serde::to_vec_named(&session(role)).expect("MessagePack"),
        )
        .expect("seals")
}

/// The same in the current form.
fn sealed_now(sealing: [u8; 32], key: &SessionKey, role: &str) -> Vec<u8> {
    SessionCrypto::new(sealing)
        .seal_bound(
            BoundFormat::SESSION,
            key.as_bytes(),
            &rmp_serde::to_vec_named(&session(role)).expect("MessagePack"),
        )
        .expect("seals")
}

/// Every row that opens in some form is moved to the current one with its
/// session and its expiry, every other row is left as it is, and a second
/// run moves none. Until the run, a load refuses a row of the earlier form
/// with an error that names the sweep, and leaves it as it is.
pub(crate) async fn moves_every_row_once(store: &impl Rows) {
    let live = i64::MAX;
    let keys: Vec<SessionKey> = (0..5).map(|_| new_key()).collect();
    let moved = [
        (keys[0], sealed_by_0_20(KEY, &keys[0], "first"), "first"),
        (
            keys[1],
            sealed_by_0_20(PREVIOUS, &keys[1], "older"),
            "older",
        ),
        (
            keys[2],
            sealed_now(PREVIOUS, &keys[2], "rotated"),
            "rotated",
        ),
    ];
    for (key, blob, _) in &moved {
        store
            .plant(&key.to_string(), Some(blob.clone()), live)
            .await;
    }
    let current = sealed_now(KEY, &keys[3], "current");
    store
        .plant(&keys[3].to_string(), Some(current.clone()), live - 1)
        .await;

    // Left as they are: a row copied from another session, bytes that are no
    // seal, a row with no value, an expired row and one no key names.
    let (copied, damaged, empty, expired) = (new_key(), new_key(), new_key(), new_key());
    let left = [
        (copied.to_string(), Some(moved[0].1.clone()), live),
        (damaged.to_string(), Some(b"AXS\x82 damaged".to_vec()), live),
        (empty.to_string(), None, live),
        (
            expired.to_string(),
            Some(sealed_by_0_20(KEY, &expired, "expired")),
            1,
        ),
        (
            "11111111-1111-4111-8111-111111111111".to_owned(),
            Some(sealed_by_0_20(KEY, &keys[4], "no key")),
            live,
        ),
    ];
    for (id, blob, expires_at) in &left {
        store.plant(id, blob.clone(), *expires_at).await;
    }

    let planted = store.rows().await;
    for (key, ..) in &moved[..2] {
        let error = store.load(key).await.expect_err("refused").to_string();
        assert!(error.contains("reseal_earlier_rows"), "{error}");
    }
    assert_eq!(store.rows().await, planted, "a refused row is kept");

    let report = store.sweep().await.expect("runs");
    assert_eq!(
        report,
        RowResealReport {
            resealed: 3,
            current: 1,
            refused: 3,
            skipped: 1,
            ..RowResealReport::default()
        }
    );
    let rows = store.rows().await;
    let row = |id: &str| rows.iter().find(|(found, ..)| found == id).expect("kept");
    for (key, old, role) in &moved {
        let (_, blob, expires_at) = row(&key.to_string());
        let blob = blob.as_ref().expect("a value");
        assert_ne!(blob, old);
        assert_eq!(*expires_at, live, "the expiry is kept");
        let opened = SessionCrypto::new(KEY)
            .open_current(BoundFormat::SESSION, key.as_bytes(), blob)
            .expect("the current key alone opens it");
        assert!(!opened.stale, "at rest in the current form");
        let loaded = store.load(key).await.expect("loads").expect("a session");
        assert_eq!(loaded.custom, session(role).custom);
    }
    assert_eq!(row(&keys[3].to_string()).1, Some(current));
    for (id, blob, expires_at) in &left {
        assert_eq!(row(id), &(id.clone(), blob.clone(), *expires_at));
    }

    let again = store.sweep().await.expect("runs again");
    assert_eq!(
        again,
        RowResealReport {
            current: 4,
            refused: 3,
            skipped: 1,
            ..RowResealReport::default()
        }
    );
    assert_eq!(store.rows().await, rows, "a second run writes nothing");
}

/// Store one session as 0.20 sealed it. For an engine's own case of a run.
#[cfg(feature = "mysql")]
pub(crate) async fn plant_an_earlier_row(store: &impl Rows) {
    let key = new_key();
    let blob = sealed_by_0_20(KEY, &key, "one");
    store
        .plant(&key.to_string(), Some(blob), i64::MAX - 1)
        .await;
}

/// More rows than one page holds are all moved.
pub(crate) async fn moves_more_than_a_page(store: &impl Rows) {
    let count = u64::try_from(2 * PAGE + 1).expect("a count");
    for _ in 0..count {
        let key = new_key();
        let blob = sealed_by_0_20(KEY, &key, "one of many");
        store.plant(&key.to_string(), Some(blob), i64::MAX).await;
    }
    let report = store.sweep().await.expect("runs");
    assert_eq!((report.resealed, report.refused), (count, 0));
    assert_eq!(store.sweep().await.expect("runs again").current, count);
}

/// A run the engine stops at one row leaves the rows before it moved and the
/// rest as they were; run again, it moves the rest.
/// `stop` makes the engine refuse a write of the row it is given, and
/// `resume` takes that back.
pub(crate) async fn goes_on_after_an_interruption(
    store: &impl Rows,
    stop: impl AsyncFn(&str),
    resume: impl AsyncFn(),
) {
    let mut keys: Vec<SessionKey> = (0..9).map(|_| new_key()).collect();
    keys.sort_by_key(SessionKey::to_string);
    for key in &keys {
        let blob = sealed_by_0_20(KEY, key, "carried");
        store.plant(&key.to_string(), Some(blob), i64::MAX).await;
    }
    let before = store.rows().await;

    stop(&keys[4].to_string()).await;
    let stopped = store.sweep().await;
    assert!(matches!(stopped, Err(SqlStoreError::Db(_))), "{stopped:?}");
    let halfway = store.rows().await;
    for (at, (old, new)) in before.iter().zip(&halfway).enumerate() {
        assert_eq!(old != new, at < 4, "row {at}");
    }

    resume().await;
    let report = store.sweep().await.expect("runs again");
    assert_eq!((report.resealed, report.current), (5, 4));
    for key in &keys {
        let loaded = store.load(key).await.expect("loads").expect("a session");
        assert_eq!(loaded.custom, session("carried").custom);
    }
}
