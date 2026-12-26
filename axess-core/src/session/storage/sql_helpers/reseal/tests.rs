//! The turns of the sweep an engine cannot be made to take on demand.

use super::*;
use crate::session::crypto::SessionCrypto;
use crate::session::id::SessionId;
use std::sync::atomic::{AtomicUsize, Ordering};

const PREVIOUS: [u8; 32] = crate::testing::test_key(0x32);

/// A store of one row that another writer changes before every write of the
/// sweep.
struct Contended {
    row: SealedRow,
    writes: AtomicUsize,
}

impl SealedSessions for Contended {
    async fn page(&self, after: &str, _: i64) -> Result<Vec<SealedRow>, sqlx::Error> {
        Ok((after < self.row.0.as_str())
            .then(|| self.row.clone())
            .into_iter()
            .collect())
    }

    async fn swap(&self, _: &SessionKey, old: &[u8], _: &[u8], _: i64) -> Result<u64, sqlx::Error> {
        assert_eq!(Some(old), self.row.1.as_deref(), "the bytes that were read");
        self.writes.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }
}

fn contended() -> Contended {
    let key = SessionKey::of(&SessionId::new(&axess_rng::SystemRng));
    let sealed = SessionCodec::encrypted(SessionCrypto::new(PREVIOUS))
        .encode_bytes(&key, &SessionData::default())
        .expect("seals");
    Contended {
        row: (key.to_string(), Some(sealed)),
        writes: AtomicUsize::new(0),
    }
}

/// A row another writer changed meanwhile is counted as changed, so the
/// caller knows to run the sweep again.
#[tokio::test]
async fn a_row_that_changed_under_the_sweep_is_counted_as_changed() {
    let store = contended();
    let codec = SessionCodec::encrypted(contract::crypto());
    let report = reseal_all_rows(&store, &codec, || 0).await.expect("runs");
    assert_eq!(
        report,
        RowResealReport {
            changed: 1,
            ..RowResealReport::default()
        }
    );
    assert_eq!(store.writes.load(Ordering::Relaxed), 1);
}

/// A plaintext store has nothing sealed: the sweep reads and writes nothing.
#[tokio::test]
async fn a_plaintext_store_has_nothing_to_move() {
    let store = contended();
    let report = reseal_all_rows(&store, &SessionCodec::plaintext(), || 0)
        .await
        .expect("runs");
    assert_eq!(report, RowResealReport::default());
    assert_eq!(store.writes.load(Ordering::Relaxed), 0);
}
