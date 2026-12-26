//! A session a sign-out could not end is ended later, by the key it has by
//! then, in the registry as in the store, and the call says when it found
//! none.

use super::*;
use crate::authn::event::AuthEventType;
use crate::authn::service::AuthnService;
use crate::authn::{AuditContext, RequestAudit};
use crate::session::data::SessionData;
use crate::session::id::SessionKey;
use crate::session::store::{
    ConditionalUpdate, CycleOutcome, MemorySessionRegistry, MemorySessionStore, SessionRegistry,
};
use crate::testing::fixtures::{start, test_clock, test_tenant, test_user, tid, uid};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::registry_double::{RegistryCall, RegistryDouble, Step};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TTL: Duration = Duration::from_secs(600);

fn key(label: &str) -> SessionKey {
    SessionKey::of(&axess_identity::testing::session(label))
}

/// Alice's session under `key("old")`, in a store and a registry, and the
/// service that ends it.
struct World {
    store: MemorySessionStore,
    registry: MemorySessionRegistry,
    identity: MockIdentityStore,
}

impl World {
    async fn new() -> Self {
        let clock = test_clock();
        let store = MemorySessionStore::new().with_clock(Arc::new(clock.clone()));
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let mut data = SessionData::default();
        data.auth_state
            .set_authenticated(uid("u1"), tid("t1"), start());
        store.save(&key("old"), &data, TTL).await.unwrap();
        registry
            .register(&uid("u1"), &key("old"), crate::Admission::immediate())
            .await
            .unwrap();
        Self {
            store,
            registry,
            identity: MockIdentityStore::new()
                .with_clock(clock)
                .with_tenant(test_tenant())
                .with_user(test_user("u1", "alice")),
        }
    }

    /// The session moves to `key("new")`, as a rotation in another tab does.
    async fn rotate(&self) {
        let data = self.store.load(&key("old")).await.unwrap().unwrap();
        let (old, new) = (key("old"), key("new"));
        let cycled = self.store.cycle(&old, &new, &data, TTL, true).await;
        assert_eq!(
            cycled.unwrap(),
            crate::session::store::CycleOutcome::Rotated
        );
        let moved = self.registry.move_session(&uid("u1"), &old, &new).await;
        assert_eq!(moved.unwrap(), crate::session::store::MoveOutcome::Moved);
    }

    fn service(
        &self,
        registry: impl SessionRegistry + 'static,
    ) -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
        AuthnService::builder(self.identity.clone(), MockFactorStore::new())
            .with_clock(test_clock())
            .with_registry(registry)
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()))
    }

    /// End the session the sign-out named by `key("old")` and `user`.
    async fn end(&self, user: Option<&str>) -> bool {
        let session = UncheckedSession {
            key: key("old"),
            user: user.map(uid),
        };
        self.service(self.registry.clone())
            .end_unchecked_session(&self.store, &session, Actor::System)
            .await
            .expect("the stores answer")
    }

    async fn stored(&self, label: &str) -> bool {
        self.store.load(&key(label)).await.unwrap().is_some()
    }

    /// The sessions the `SessionInvalidated` rows name.
    fn recorded(&self) -> Vec<Option<SessionKey>> {
        self.identity
            .events()
            .iter()
            .filter(|event| event.event_type == AuthEventType::SessionInvalidated)
            .map(|event| event.session_key)
            .collect()
    }
}

/// The row names the user when the sign-out could not.
#[tokio::test]
async fn a_session_still_under_its_key_is_ended_whoever_it_was() {
    for user in [None, Some("u1")] {
        let world = World::new().await;
        assert!(world.end(user).await);
        assert!(!world.stored("old").await);
        assert_eq!(
            world.registry.active_sessions(&uid("u1")).await.unwrap(),
            Vec::new()
        );
        assert_eq!(world.recorded(), [Some(key("old"))]);
        // Called again, it finds nothing left to end.
        assert!(!world.end(user).await);
        assert_eq!(world.recorded().len(), 1);
    }
}

/// A rotation since the sign-out took the session, and the copy of its
/// cookie, to another key: the session ends there. Deleting the row under the
/// old key would have ended nothing.
#[tokio::test]
async fn a_session_that_rotated_since_is_followed_to_its_key() {
    let world = World::new().await;
    world.rotate().await;
    assert!(world.end(Some("u1")).await);
    assert!(!world.stored("new").await);
    let held = world.registry.is_valid(&uid("u1"), &key("new")).await;
    assert!(!held.unwrap());
    assert_eq!(world.recorded(), [Some(key("new"))]);
}

/// With no user, a session that moved cannot be found, and the call says so.
#[tokio::test]
async fn a_moved_session_of_nobody_known_is_not_called_ended() {
    let world = World::new().await;
    world.rotate().await;
    assert!(!world.end(None).await);
    assert!(world.stored("new").await);
    assert!(world.recorded().is_empty());
}

/// A registry that still does not answer ends nothing: the call is made
/// again.
#[tokio::test]
async fn a_registry_that_does_not_answer_ends_nothing() {
    let world = World::new().await;
    let silent = RegistryDouble::over(world.registry.clone());
    let service = world.service(silent.before(|_, _| async { Step::Fail("down") }));
    let session = UncheckedSession {
        key: key("old"),
        user: Some(uid("u1")),
    };
    let refused = service
        .end_unchecked_session(&world.store, &session, Actor::System)
        .await;
    assert!(
        matches!(refused, Err(AuthnError::ExternalService(_))),
        "{refused:?}"
    );
    assert!(world.stored("old").await);
    assert!(world.recorded().is_empty());
}

/// An impersonated session that rotated since is ended with the entry the
/// impersonation holds under the administrator, which would count against
/// the administrator's sessions.
#[tokio::test]
async fn a_rotated_impersonation_ends_with_the_administrators_entry() {
    for rotated in [false, true] {
        let world = World::new().await;
        let mut data = world.store.load(&key("old")).await.unwrap().unwrap();
        assert!(data.auth_state.set_impersonator(uid("admin"), start()));
        world.store.save(&key("old"), &data, TTL).await.unwrap();
        let signed_in = data.auth_state.signed_in().unwrap();
        let anchor = signed_in.impersonator.unwrap().registry_anchor(&uid("u1"));
        world
            .registry
            .register(&uid("admin"), &anchor, crate::Admission::immediate())
            .await
            .unwrap();
        if rotated {
            world.rotate().await;
        }

        assert!(world.end(Some("u1")).await);

        let held = world.registry.active_sessions(&uid("admin")).await;
        assert_eq!(held.unwrap(), Vec::new(), "rotated: {rotated}");
    }
}

/// What a [`Failing`] store does not do for one key.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    /// The next load gets no answer.
    Load,
    /// The next delete gets no answer.
    Delete,
    /// The row is there and does not read, at any load.
    Damaged,
}

/// A store that fails one key in one way.
#[derive(Clone)]
struct Failing {
    rows: MemorySessionStore,
    fails: Arc<Mutex<Option<(Fault, SessionKey)>>>,
}

impl Failing {
    fn over(world: &World, fault: Fault, label: &str) -> Self {
        Self {
            rows: world.store.clone(),
            fails: Arc::new(Mutex::new(Some((fault, key(label))))),
        }
    }

    /// The outage `fault` stands for, once.
    fn outage(&self, fault: Fault, key: &SessionKey) -> std::io::Result<()> {
        let hit = (fault, *key);
        match self.fails.lock().unwrap().take_if(|at| *at == hit) {
            Some(_) => Err(std::io::Error::other("store unavailable")),
            None => Ok(()),
        }
    }
}

impl SessionStore for Failing {
    type Error = std::io::Error;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        error.kind() == std::io::ErrorKind::InvalidData
    }
    async fn find_sessions_for_user(
        &self,
        user: &crate::authn::ids::UserId,
        limit: usize,
    ) -> Result<Vec<(SessionKey, SessionData)>, Self::Error> {
        let Ok(rows) = self.rows.find_sessions_for_user(user, limit).await;
        Ok(rows)
    }
    async fn load(&self, key: &SessionKey) -> Result<Option<SessionData>, Self::Error> {
        self.outage(Fault::Load, key)?;
        let Ok(row) = self.rows.load(key).await;
        let damaged = *self.fails.lock().unwrap() == Some((Fault::Damaged, *key));
        if damaged && row.is_some() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(row)
    }
    async fn save(&self, k: &SessionKey, d: &SessionData, ttl: Duration) -> std::io::Result<()> {
        let Ok(()) = self.rows.save(k, d, ttl).await;
        Ok(())
    }
    async fn delete(&self, key: &SessionKey) -> Result<(), Self::Error> {
        self.outage(Fault::Delete, key)?;
        let Ok(()) = self.rows.delete(key).await;
        Ok(())
    }
    async fn update(
        &self,
        k: &SessionKey,
        d: &SessionData,
        ttl: Duration,
    ) -> std::io::Result<bool> {
        let Ok(updated) = self.rows.update(k, d, ttl).await;
        Ok(updated)
    }
    async fn update_if_revision(
        &self,
        key: &SessionKey,
        revision: u64,
        data: &SessionData,
        ttl: Duration,
    ) -> Result<ConditionalUpdate, Self::Error> {
        let Ok(updated) = self.rows.update_if_revision(key, revision, data, ttl).await;
        Ok(updated)
    }
    async fn cycle(
        &self,
        old: &SessionKey,
        new: &SessionKey,
        data: &SessionData,
        ttl: Duration,
        require_old: bool,
    ) -> Result<CycleOutcome, Self::Error> {
        let Ok(cycled) = self.rows.cycle(old, new, data, ttl, require_old).await;
        Ok(cycled)
    }
    async fn prune_expired(&self) -> Result<u64, Self::Error> {
        let Ok(pruned) = self.rows.prune_expired().await;
        Ok(pruned)
    }
}

/// A store that fails at a delete is asked again: the second call finds what
/// the first left, ends it and writes the audit row.
#[tokio::test]
async fn a_call_after_a_delete_that_failed_ends_the_session() {
    for (rotated, user, fails) in [
        (false, None, "old"),
        (false, Some("u1"), "old"),
        (true, Some("u1"), "old"),
        (true, Some("u1"), "new"),
    ] {
        let case = format!("rotated {rotated}, user {user:?}, the delete of {fails} fails");
        let world = World::new().await;
        if rotated {
            world.rotate().await;
        }
        let store = Failing::over(&world, Fault::Delete, fails);
        let service = world.service(world.registry.clone());
        let session = UncheckedSession {
            key: key("old"),
            user: user.map(uid),
        };
        let first = service
            .end_unchecked_session(&store, &session, Actor::System)
            .await;
        assert!(
            matches!(first, Err(AuthnError::ExternalService(_))),
            "{case}: {first:?}"
        );
        assert!(world.recorded().is_empty(), "{case}");

        let second = service
            .end_unchecked_session(&store, &session, Actor::System)
            .await;

        assert!(second.unwrap(), "{case}");
        assert!(!world.stored("old").await, "{case}");
        assert!(!world.stored("new").await, "{case}");
        let held = world.registry.active_sessions(&uid("u1")).await.unwrap();
        assert_eq!(held, Vec::new(), "{case}");
        let ended = if rotated { "new" } else { "old" };
        assert_eq!(world.recorded(), [Some(key(ended))], "{case}");
    }
}

/// A read that gets no answer ends nothing, at the key the call was given or
/// at the one the session moved to: what the row says, an impersonation's
/// administrator for one, is not known. A row that is there and does not read
/// says nothing at any later call either, and goes like any other.
#[tokio::test]
async fn a_read_without_an_answer_ends_nothing_and_a_damaged_row_goes() {
    for (rotated, fails) in [(false, "old"), (true, "old"), (true, "new")] {
        for fault in [Fault::Load, Fault::Damaged] {
            let outage = fault == Fault::Load;
            let case = format!("rotated {rotated}, the row at {fails}, an outage: {outage}");
            let world = World::new().await;
            if rotated {
                world.rotate().await;
            }
            let store = Failing::over(&world, fault, fails);
            let service = world.service(world.registry.clone());
            let session = UncheckedSession {
                key: key("old"),
                user: Some(uid("u1")),
            };
            let end = || service.end_unchecked_session(&store, &session, Actor::System);
            let now = if rotated { "new" } else { "old" };
            if outage {
                let first = end().await;
                assert!(
                    matches!(first, Err(AuthnError::ExternalService(_))),
                    "{case}: {first:?}"
                );
                assert!(world.stored(now).await, "{case}");
                let held = world.registry.is_valid(&uid("u1"), &key(now)).await;
                assert!(held.unwrap(), "{case}");
                assert!(world.recorded().is_empty(), "{case}");
            }

            assert!(end().await.unwrap(), "{case}");

            assert!(!world.stored(now).await, "{case}");
            assert_eq!(world.recorded(), [Some(key(now))], "{case}");
        }
    }
}

/// A registry that fails to end the entry leaves the row, which alone names
/// the user when the sign-out could not: the second call finds both. So also
/// where the service was given the session store.
#[tokio::test]
async fn a_call_after_an_entry_that_did_not_end_ends_the_session() {
    let world = World::new().await;
    let failed = Arc::new(AtomicBool::new(false));
    let registry = RegistryDouble::over(world.registry.clone()).before(move |call, _| {
        let fails = matches!(call, RegistryCall::InvalidateSession { .. })
            && !failed.swap(true, Ordering::SeqCst);
        async move {
            if fails {
                Step::Fail("down")
            } else {
                Step::Forward
            }
        }
    });
    let service = AuthnService::builder(world.identity.clone(), MockFactorStore::new())
        .with_clock(test_clock())
        .with_registry(registry)
        .with_session_store(world.store.clone())
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = UncheckedSession {
        key: key("old"),
        user: None,
    };
    let first = service
        .end_unchecked_session(&world.store, &session, Actor::System)
        .await;
    assert!(
        matches!(first, Err(AuthnError::ExternalService(_))),
        "{first:?}"
    );

    let second = service
        .end_unchecked_session(&world.store, &session, Actor::System)
        .await;

    assert!(second.unwrap());
    assert!(!world.stored("old").await);
    let held = world.registry.active_sessions(&uid("u1")).await.unwrap();
    assert_eq!(held, Vec::new());
    assert_eq!(world.recorded(), [Some(key("old"))]);
}
