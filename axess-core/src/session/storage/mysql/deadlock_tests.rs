//! Rotations the server refuses as a deadlock, against a real MySQL server,
//! ignored by default
//! (`MYSQL_URL=mysql://root:mysql@localhost:3306/axess_test`).

use super::*;
use crate::session::crypto::SessionCrypto;
use crate::session::id::SessionId;
use crate::testing::sql_live;
use axess_rng::SystemRng;

const TTL: Duration = Duration::from_secs(60);

/// Sessions that sign in at one moment, none of them stored before, are all
/// rotated. The delete of each old row finds none, for which InnoDB locks
/// the gap the others insert into, so it refuses some of them as a deadlock;
/// those run again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn sessions_rotated_together_are_all_stored() {
    const ROUNDS: usize = 12;
    const TOGETHER: usize = 16;
    let store = MysqlSessionStore::new(
        sql_live::mysql_pool(16).await,
        SessionCrypto::new(crate::testing::test_key(3)),
    );
    store.init_schema().await.expect("init_schema");
    let new_key = || SessionKey::of(&SessionId::new(&SystemRng));
    for _ in 0..ROUNDS {
        let mut rotations = tokio::task::JoinSet::new();
        for _ in 0..TOGETHER {
            let (store, old, new) = (store.clone(), new_key(), new_key());
            rotations.spawn(async move {
                let data = SessionData::default();
                store.cycle(&old, &new, &data, TTL, false).await
            });
        }
        while let Some(outcome) = rotations.join_next().await {
            let outcome = outcome.unwrap().expect("a rotation");
            assert_eq!(outcome, CycleOutcome::Rotated);
        }
    }
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&store.pool)
        .await
        .unwrap();
    assert_eq!(rows, (ROUNDS * TOGETHER) as i64);
}

/// A signed-in session's rotation whose write the server refuses with
/// SQLSTATE 40001 runs again: the session is under its new key and no longer
/// under the old one. A trigger refuses the first two writes. Its table keeps
/// what a refused statement wrote, so it counts them.
#[tokio::test]
#[ignore = "requires a running MySQL (MYSQL_URL)"]
async fn a_conditional_rotation_the_server_gave_up_runs_again() {
    let store = MysqlSessionStore::new(
        sql_live::mysql_pool(4).await,
        SessionCrypto::new(crate::testing::test_key(3)),
    );
    store.init_schema().await.expect("init_schema");
    let new_key = || SessionKey::of(&SessionId::new(&SystemRng));
    let (old, new) = (new_key(), new_key());
    let data = SessionData::default();
    store.save(&old, &data, TTL).await.expect("stored");
    for statement in [
        "CREATE TABLE writes (n INT) ENGINE = MyISAM",
        "CREATE TRIGGER give_up BEFORE INSERT ON sessions FOR EACH ROW \
         BEGIN \
           INSERT INTO writes VALUES (1); \
           IF (SELECT COUNT(*) FROM writes) <= 2 THEN \
             SIGNAL SQLSTATE '40001' SET MYSQL_ERRNO = 1213, MESSAGE_TEXT = 'given up'; \
           END IF; \
         END",
    ] {
        sqlx::raw_sql(statement)
            .execute(&store.pool)
            .await
            .expect("the server refuses the first writes");
    }

    let outcome = store
        .cycle_if_revision(&old, &new, &data, TTL, true, data.revision)
        .await
        .expect("runs again");
    assert_eq!(outcome, CycleOutcome::Rotated);
    assert!(store.load(&new).await.expect("a read").is_some());
    assert!(store.load(&old).await.expect("a read").is_none());
    let writes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM writes")
        .fetch_one(&store.pool)
        .await
        .expect("a count");
    assert_eq!(writes, 3, "two refused and the one that stands");
}
