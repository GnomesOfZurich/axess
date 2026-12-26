//! In-memory [`RefreshTokenStore`] for unit tests and single-node
//! development.
//!
//! Backed by the shared [`crate::store::MemoryStore`]. `store_token`
//! delegates to `MemoryStore::put` with `ttl = (token.expires_at -
//! clock.now()).max(ZERO)`, where `clock` is the store's injected clock
//! ([`with_clock`](MemoryRefreshTokenStore::with_clock), default the system
//! clock), so entries auto-evict at `expires_at`. The
//! secondary-index operations (`find_token`, `active_tokens`,
//! `revoke_*`) use the backend's `snapshot()` + `update()` helpers
//! because the `Store<K, V>` trait carries no iteration primitive.
//!
//! **Not suitable for production.** The lookup path is a linear scan
//! over the snapshot (leaking timing information), there's no
//! persistence across restarts, and contents are not encrypted at
//! rest. Matches the positioning of the other `mock_*` doubles in
//! this module.

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::session::refresh::{
    DeviceTokenRevocation, RefreshToken, RefreshTokenId, RefreshTokenStore, RevocationReason,
    RotationOutcome, TokenFamilyId,
};
use crate::store::{MemoryStore, Store};
use axess_clock::Clock;
use std::sync::Arc;
use std::time::Duration;

/// In-memory refresh token store backed by [`MemoryStore`].
#[derive(Clone, Default)]
pub struct MemoryRefreshTokenStore {
    inner: MemoryStore<RefreshTokenId, RefreshToken>,
    /// Serialises `issue_capped`, so the cap count and its evictions are
    /// one step to concurrent issuers.
    issue_lock: Arc<tokio::sync::Mutex<()>>,
}

/// Infallible error for the in-memory refresh token store. Aliased to
/// `std::convert::Infallible` so the empty error type behaves the
/// canonical way in `?`-propagation and exhaustive matches.
pub type MemoryRefreshStoreError = std::convert::Infallible;

impl MemoryRefreshTokenStore {
    /// Create an empty in-memory refresh token store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Drive row expiry from `clock` instead of the system clock, so a test
    /// outlives a token by advancing a mock clock.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.inner = self.inner.with_clock(clock);
        self
    }
}

impl MemoryRefreshTokenStore {
    /// Revoke `id` for `reason`, keeping the reason of a token that was
    /// already revoked.
    fn revoke_as(
        &self,
        id: &RefreshTokenId,
        reason: RevocationReason,
        at: Option<axess_clock::Timestamp>,
    ) {
        let now = at.unwrap_or_else(|| self.inner.clock().now());
        self.inner.update(id, |t| {
            if !t.revoked {
                t.revoked = true;
                t.revoked_reason = Some(reason);
                t.revoked_at = Some(now);
            }
        });
    }
}

impl RefreshTokenStore for MemoryRefreshTokenStore {
    type Error = MemoryRefreshStoreError;

    async fn store_token(&self, token: &RefreshToken) -> Result<(), Self::Error> {
        // TTL = expires_at - the store's now, saturating at zero. An
        // expired-on-arrival token is stored with TTL=0 → invisible to
        // every subsequent `get`. The store is infallible so the
        // `unwrap_or` is hit on a negative span only. A token that never
        // expires is kept for the longest TTL, which the store never ends.
        let ttl = match token.expires_at {
            axess_clock::Until::At(end) => {
                Duration::try_from(end.since(self.inner.clock().now())).unwrap_or(Duration::ZERO)
            }
            axess_clock::Until::Forever => Duration::MAX,
        };
        self.inner.put(&token.id, token, ttl).await
    }

    async fn find_token(&self, token_hash: &str) -> Result<Option<RefreshToken>, Self::Error> {
        // Linear scan over the snapshot; fine for tests; production
        // backends index by `token_hash` directly.
        let found = self
            .inner
            .snapshot()
            .into_iter()
            .find(|(_, t)| t.token_hash == token_hash)
            .map(|(_, t)| t);
        Ok(found)
    }

    async fn revoke_token(&self, token_id: &RefreshTokenId) -> Result<(), Self::Error> {
        let serial = self.issue_lock.lock().await;
        self.revoke_as(token_id, RevocationReason::Explicit, None);
        drop(serial);
        Ok(())
    }

    async fn revoke_user_tokens(&self, user_id: &UserId) -> Result<(), Self::Error> {
        let serial = self.issue_lock.lock().await;
        for (id, token) in self.inner.snapshot() {
            if &token.user_id == user_id {
                self.revoke_as(&id, RevocationReason::Explicit, None);
            }
        }
        drop(serial);
        Ok(())
    }

    async fn revoke_family(
        &self,
        user_id: &UserId,
        family_id: &TokenFamilyId,
    ) -> Result<(), Self::Error> {
        let serial = self.issue_lock.lock().await;
        for (id, token) in self.inner.snapshot() {
            if &token.user_id == user_id && token.family_id.as_ref() == Some(family_id) {
                self.revoke_as(&id, RevocationReason::Compromise, None);
            }
        }
        drop(serial);
        Ok(())
    }

    async fn revoke_device_tokens(
        &self,
        tenant_id: &TenantId,
        device_id: &DeviceId,
    ) -> Result<DeviceTokenRevocation, Self::Error> {
        let serial = self.issue_lock.lock().await;
        let mut tokens = 0;
        for (id, token) in self.inner.snapshot() {
            if &token.tenant_id == tenant_id
                && token.device_id.as_ref() == Some(device_id)
                && !token.revoked
            {
                self.revoke_as(&id, RevocationReason::Device, None);
                tokens += 1;
            }
        }
        drop(serial);
        Ok(DeviceTokenRevocation::Revoked { tokens })
    }

    async fn active_tokens(&self, user_id: &UserId) -> Result<Vec<RefreshToken>, Self::Error> {
        let mut tokens: Vec<RefreshToken> = self
            .inner
            .snapshot()
            .into_iter()
            .filter(|(_, t)| &t.user_id == user_id && !t.revoked)
            .map(|(_, t)| t)
            .collect();
        tokens.sort_by_key(|t| t.issued_at);
        Ok(tokens)
    }

    // ── Required transactional methods ──────────────────────────────────
    //
    // Each takes several steps on the shared map, and so do the revocations.
    // The lock makes one of them at a time: a revocation that ran between the
    // two steps of a rotation would miss the token the rotation stores.

    async fn issue_capped(
        &self,
        new_token: &RefreshToken,
        max_per_user: usize,
    ) -> Result<(), Self::Error> {
        // The count, the evictions and the insert are a single step to every
        // other issuer.
        let serial = self.issue_lock.lock().await;
        let active = self.active_tokens(&new_token.user_id).await?;
        let surplus = (active.len() + 1).saturating_sub(max_per_user);
        for token in active.iter().take(surplus) {
            self.revoke_as(&token.id, RevocationReason::Evicted, None);
        }
        let stored = self.store_token(new_token).await;
        drop(serial);
        stored
    }

    async fn rotate_token(
        &self,
        parent_id: &RefreshTokenId,
        new_token: &RefreshToken,
    ) -> Result<RotationOutcome, Self::Error> {
        let serial = self.issue_lock.lock().await;
        // Conditional, as the contract requires: the parent is revoked only
        // if it was not already, and that test-and-set happens under the
        // map's per-entry lock. A parent already revoked (or gone) means a
        // parallel refresh won, and nothing is stored.
        let mut won = false;
        let existed = self.inner.update(parent_id, |t| {
            if !t.revoked {
                t.revoked = true;
                t.revoked_reason = Some(RevocationReason::Rotated);
                t.revoked_at = Some(new_token.issued_at);
                won = true;
            }
        });
        if !(existed && won) {
            return Ok(RotationOutcome::ParentAlreadyRevoked);
        }
        self.store_token(new_token).await?;
        drop(serial);
        Ok(RotationOutcome::Rotated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::refresh::RefreshTokenId;
    use axess_clock::testing::Shift;
    use axess_rng::testing::MockRng;
    use std::sync::Arc;

    fn token(rng: &MockRng, user: UserId, hash: &str) -> RefreshToken {
        let now = axess_clock::testing::MockClock::reference_time();
        RefreshToken {
            id: RefreshTokenId::new(rng),
            user_id: user,
            tenant_id: axess_identity::testing::tenant("t1"),
            token_hash: hash.to_string(),
            issued_at: now,
            expires_at: axess_clock::Until::At(now.plus(axess_clock::SignedDuration::days(1))),
            revoked: false,
            device_info: None,
            family_id: None,
            device_id: None,
            authn_time: None,
            revoked_reason: None,
            revoked_at: None,
            tenant_provider: None,
        }
    }

    /// Row expiry follows the injected clock: a token is visible until the
    /// mock clock passes its `expires_at`, whatever the real date is.
    #[tokio::test]
    async fn rows_expire_on_the_injected_clock() {
        use axess_clock::Timestamp;
        let origin = Timestamp::from_utc(2031, 3, 1, 12, 0, 0).unwrap();
        let clock = axess_clock::testing::MockClock::at(origin);
        let store = MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone()));
        let mut t = token(&MockRng::new(3), axess_identity::testing::user("u1"), "h");
        t.issued_at = origin;
        t.expires_at = axess_clock::Until::At(origin.plus(axess_clock::SignedDuration::days(1)));
        store.store_token(&t).await.unwrap();

        clock.advance(axess_clock::SignedDuration::hours(23));
        assert!(store.find_token("h").await.unwrap().is_some());
        clock.advance(axess_clock::SignedDuration::hours(2));
        assert!(store.find_token("h").await.unwrap().is_none());
    }

    /// A revocation of all of a user's tokens beside a rotation of one leaves
    /// none in use, whichever comes first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_revocation_beside_a_rotation_leaves_no_token() {
        let rng = MockRng::new(5);
        let user = axess_identity::testing::user("u1");
        for round in 0..2000 {
            let store = MemoryRefreshTokenStore::new()
                .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()));
            let parent = token(&rng, user, &format!("parent-{round}"));
            let child = token(&rng, user, &format!("child-{round}"));
            store.store_token(&parent).await.unwrap();
            let start = Arc::new(tokio::sync::Barrier::new(2));
            let rotation = {
                let (store, start) = (store.clone(), start.clone());
                tokio::spawn(async move {
                    start.wait().await;
                    store.rotate_token(&parent.id, &child).await.unwrap()
                })
            };
            start.wait().await;
            store.revoke_user_tokens(&user).await.unwrap();
            rotation.await.unwrap();
            let left = store.active_tokens(&user).await.unwrap().len();
            assert_eq!(left, 0, "round {round}");
        }
    }

    /// Of N parallel rotations of one parent, exactly one stores a child.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn parallel_rotations_of_one_parent_yield_one_child() {
        let rng = MockRng::new(1);
        let user = axess_identity::testing::user("u1");
        for round in 0..200 {
            let store = Arc::new(
                MemoryRefreshTokenStore::new()
                    .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference())),
            );
            let parent = token(&rng, user, &format!("parent-{round}"));
            store.store_token(&parent).await.unwrap();
            let tasks: Vec<_> = (0..8)
                .map(|i| {
                    let store = store.clone();
                    let child = token(&rng, user, &format!("child-{round}-{i}"));
                    let parent_id = parent.id;
                    tokio::spawn(
                        async move { store.rotate_token(&parent_id, &child).await.unwrap() },
                    )
                })
                .collect();
            let mut rotated = 0;
            for task in tasks {
                if matches!(task.await.unwrap(), RotationOutcome::Rotated) {
                    rotated += 1;
                }
            }
            assert_eq!(rotated, 1, "round {round}: {rotated} rotations won");
            assert_eq!(store.active_tokens(&user).await.unwrap().len(), 1);
        }
    }
}
