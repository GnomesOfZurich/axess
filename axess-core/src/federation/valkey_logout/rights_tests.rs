//! The `sid` store and the replay log on a Valkey user restricted by command
//! and by key, against a live server. The lists are those of the chapter on
//! the backends (`docs/sessions/backends.md`): change both together.

use super::tests::{ISS, client, ids, key};
use super::*;
use crate::testing::valkey_server::AclUser;
use axess_clock::testing::Shift;

/// The commands of the `sid` store.
const SID_STORE: [&str; 18] = [
    "del",
    "eval",
    "exists",
    "expire",
    "get",
    "hdel",
    "hget",
    "hgetall",
    "hrandfield",
    "hset",
    "mget",
    "sadd",
    "set",
    "smembers",
    "srem",
    "zadd",
    "zrangebyscore",
    "zrem",
];

/// The commands of the replay log.
const REPLAY_LOG: [&str; 4] = ["del", "eval", "get", "set"];

/// The rules of a user with `commands` but for `without`, and the keys
/// `pattern` names. `PING` is the connection's own check.
fn rules(commands: &[&str], without: &str, pattern: String) -> Vec<String> {
    let commands = commands.iter().chain(&["ping"]);
    commands
        .filter(|command| **command != without)
        .map(|command| format!("+{command}"))
        .chain([pattern])
        .collect()
}

/// Every operation of the store, in an order that has every script send every
/// command it can.
async fn every_operation(s: &ValkeySidStore) -> Result<(), SidStoreError> {
    let (alice, bob, sa, sb, acme, _) = ids();
    let at = axess_clock::testing::MockClock::reference_time();
    let later = at.plus(axess_clock::SignedDuration::minutes(1));
    for (sub, user, session) in [("sub-a", alice, sa), ("sub-b", bob, sb)] {
        s.register_subject_session(ISS, sub, Some("x"), Some(acme), user, session)
            .await?;
    }
    s.insert_displacing(key("x"), "sub-a", Some(acme), alice, sa, at)
        .await?;
    let displaced = s
        .insert_displacing(key("x"), "sub-b", Some(acme), bob, sb, at)
        .await?
        .expect("alice's mapping is displaced");
    assert!(s.get(&key("x"), Some(&acme)).await?.is_some());
    assert_eq!(s.owed_ends_before(later, 8).await?.len(), 1);
    assert!(s.remove_if_session(&key("x"), &sb).await?.is_some());
    let restored = s.restore_if_vacant(key("x"), displaced).await?;
    assert_eq!(restored, RestoreOutcome::Restored);
    assert!(!s.settle_owed_end(&sa).await?, "nothing is owed any more");
    assert_eq!(s.subject_sessions(ISS, "sub-a", None).await?.len(), 1);
    assert_eq!(s.remove_session(&sa).await?, 1);
    assert!(!s.forget_subject_session(ISS, &alice, &sa).await?);
    s.note_logout(ISS, Some("x"), Some("sub-a"), Some(&acme), later)
        .await?;
    let noted = s.logout_noted_after(ISS, Some("x"), "sub-a", Some(&acme), at);
    assert!(noted.await?);
    Ok(())
}

/// The rights of the chapter are enough for every operation, and an
/// operation fails, naming the command, where any one of them is missing.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_rights_of_the_chapter_are_what_the_sid_store_needs() {
    let admin = client().await;
    for without in ["none"].iter().chain(&SID_STORE) {
        let sweep = crate::testing::valkey_sweep::on_node("logout_rights");
        let pattern = format!("~{{{}}}:v2:*", sweep.prefix());
        let (user, client) = AclUser::signed_in(&admin, &rules(&SID_STORE, without, pattern)).await;
        let store = ValkeySidStore::new(client)
            .with_prefix(sweep.prefix())
            .expect("a prefix with a tag");
        let done = every_operation(&store).await;
        user.remove(&admin).await;
        match done {
            Ok(()) => assert_eq!(*without, "none", "the store never sends it"),
            Err(error) => assert!(
                error.to_string().contains(&format!("the '{without}'")),
                "without {without}: {error}"
            ),
        }
    }
}

/// As above, for the replay log.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn valkey_logout_rights_of_the_chapter_are_enough_for_the_replay_log() {
    let admin = client().await;
    let sweep = crate::testing::valkey_sweep::on_node("logout_rights_log");
    let pattern = format!("~{}:jti:*", sweep.prefix());
    let (user, client) = AclUser::signed_in(&admin, &rules(&REPLAY_LOG, "none", pattern)).await;
    let log = ValkeyReplayLog::new(client).with_prefix(sweep.prefix());
    let now = axess_clock::testing::MockClock::reference_time();
    assert_eq!(log.record(ISS, "j", now).await.unwrap(), Recorded::New);
    log.settle(ISS, "j").await.unwrap();
    assert_eq!(log.record(ISS, "j", now).await.unwrap(), Recorded::Replay);
    log.forget(ISS, "j").await.unwrap();
    assert_eq!(log.record(ISS, "j", now).await.unwrap(), Recorded::New);
    user.remove(&admin).await;
}
