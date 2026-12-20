//! Shared fixtures for the `refresh` `*_tests` modules: the config, clock
//! and store every scenario starts from, and a forwarding spy store. Kept
//! in a dedicated submodule so the per-scenario test files stay focused on
//! assertions rather than scaffolding.

use super::*;

pub(super) fn test_config() -> RefreshTokenConfig {
    RefreshTokenConfig {
        ttl: std::time::Duration::from_hours(30 * 24),
        max_per_user: 3,
        rotation: true,
        hash_pepper: None,
        // Most scenarios bind a device string without keying the digest.
        allow_unkeyed_hashes: true,
        ..Default::default()
    }
}

/// The fixed instant the refresh tests run at.
pub(super) fn now() -> Timestamp {
    use axess_clock::Timestamp;
    Timestamp::from_utc(2031, 3, 1, 12, 0, 0).unwrap()
}

/// A store whose clock is [`now`], so row expiry does not depend on when the
/// test runs.
pub(super) fn store() -> crate::testing::MemoryRefreshTokenStore {
    crate::testing::MemoryRefreshTokenStore::new().with_clock(std::sync::Arc::new(
        axess_clock::testing::MockClock::at(now()),
    ))
}

pub(super) fn fixture_user() -> UserId {
    axess_identity::testing::user("user-1")
}

pub(super) fn fixture_tenant() -> TenantId {
    axess_identity::testing::tenant("tenant-1")
}

/// A refresh store that forwards every call to an in-memory store and
/// counts the compromise hook's calls. `without_device_index` (with the
/// `device` feature) makes it a store that cannot revoke by device, as one
/// written before that method existed. `rotate_before_next_revoke` lets a
/// refresh land between a logout's load of its token and its revocation.
pub(super) struct SpyRefreshStore {
    inner: crate::testing::MemoryRefreshTokenStore,
    compromises: std::sync::atomic::AtomicUsize,
    device_index: bool,
    rotate_before_revoke: std::sync::Mutex<Option<RefreshToken>>,
}

impl SpyRefreshStore {
    /// A spy over [`store`].
    pub(super) fn new() -> Self {
        Self {
            inner: store(),
            compromises: std::sync::atomic::AtomicUsize::new(0),
            device_index: true,
            rotate_before_revoke: std::sync::Mutex::new(None),
        }
    }

    /// Have the next `revoke_token` first rotate the token it names to
    /// `child`, as a refresh does that lands after a logout loaded the token
    /// and before the logout revokes it.
    pub(super) fn rotate_before_next_revoke(&self, child: RefreshToken) {
        *self.rotate_before_revoke.lock().expect("the spy's lock") = Some(child);
    }

    /// Answer `revoke_device_tokens` as the trait's provided body does.
    #[cfg(feature = "device")]
    pub(super) fn without_device_index(mut self) -> Self {
        self.device_index = false;
        self
    }

    /// How often the compromise hook ran.
    pub(super) fn compromises(&self) -> usize {
        self.compromises.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl RefreshTokenStore for SpyRefreshStore {
    type Error = std::convert::Infallible;

    async fn store_token(&self, t: &RefreshToken) -> Result<(), Self::Error> {
        self.inner.store_token(t).await
    }

    async fn find_token(&self, h: &str) -> Result<Option<RefreshToken>, Self::Error> {
        self.inner.find_token(h).await
    }

    async fn revoke_token(&self, id: &RefreshTokenId) -> Result<(), Self::Error> {
        let child = self
            .rotate_before_revoke
            .lock()
            .expect("the spy's lock")
            .take();
        if let Some(child) = child {
            let rotated = self.inner.rotate_token(id, &child).await?;
            assert_eq!(rotated, RotationOutcome::Rotated, "the racing refresh");
        }
        self.inner.revoke_token(id).await
    }

    async fn revoke_user_tokens(&self, u: &UserId) -> Result<(), Self::Error> {
        self.inner.revoke_user_tokens(u).await
    }

    async fn revoke_device_tokens(
        &self,
        t: &TenantId,
        d: &crate::authn::ids::DeviceId,
    ) -> Result<DeviceTokenRevocation, Self::Error> {
        if !self.device_index {
            return Ok(DeviceTokenRevocation::Unsupported);
        }
        self.inner.revoke_device_tokens(t, d).await
    }

    async fn active_tokens(&self, u: &UserId) -> Result<Vec<RefreshToken>, Self::Error> {
        self.inner.active_tokens(u).await
    }

    async fn revoke_family(&self, u: &UserId, f: &TokenFamilyId) -> Result<(), Self::Error> {
        self.inner.revoke_family(u, f).await
    }

    async fn issue_capped(&self, t: &RefreshToken, max: usize) -> Result<(), Self::Error> {
        self.inner.issue_capped(t, max).await
    }

    async fn rotate_token(
        &self,
        p: &RefreshTokenId,
        t: &RefreshToken,
    ) -> Result<RotationOutcome, Self::Error> {
        self.inner.rotate_token(p, t).await
    }

    async fn on_token_compromise(
        &self,
        u: &UserId,
        f: &TokenFamilyId,
        devices: &[(TenantId, crate::authn::ids::DeviceId)],
    ) {
        self.compromises
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.on_token_compromise(u, f, devices).await;
    }
}
