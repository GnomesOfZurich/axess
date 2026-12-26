//! Refreshing a session only while the device the token was issued to is
//! still trusted.

use super::rotation::{DeviceCheckDecided, DeviceGate, DeviceRefusal, Keyed, Refresh};
// Named by the doc links below.
#[cfg(doc)]
use super::types::RefreshError;
use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::{DeviceStore, DeviceTrustLevel};
use std::future::Future;
use std::pin::Pin;

/// The device check against a [`DeviceStore`]: the token's device must be
/// loadable, not `Revoked`, and unowned or owned by the token's user; a
/// store that cannot answer refuses.
struct CheckedAgainst<'a, D>(&'a D);

impl<D: DeviceStore> DeviceGate for CheckedAgainst<'_, D> {
    fn check<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        user: &'a UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Keyed, DeviceRefusal>> + Send + 'a>> {
        Box::pin(async move {
            match self.0.load_fresh(tenant, device).await {
                Ok(Some(device)) if device.trust_level != DeviceTrustLevel::Revoked => {
                    match device.user_id.as_ref() {
                        Some(owner) if owner != user => Err(DeviceRefusal::OtherOwner),
                        _ => Ok(Keyed(device.bindings.iter().any(|binding| {
                            matches!(binding, crate::device::DeviceBinding::Key { .. })
                        }))),
                    }
                }
                Ok(_) => Err(DeviceRefusal::Revoked),
                Err(error) => Err(DeviceRefusal::Store(error.to_string())),
            }
        })
    }
}

impl<'a, F> Refresh<'a, F> {
    /// Check the device the token was issued to before anything is rotated.
    ///
    /// A token carries the id of its device (`RefreshToken::device_id`).
    /// When it has one, the device is loaded from `devices`, and the refresh
    /// is refused with [`RefreshError::DeviceRevoked`] when the device is
    /// `Revoked` or no longer exists (the retention sweep purges revoked
    /// rows, so a purged device is a revoked one), and with
    /// [`RefreshError::DeviceMismatch`] when another user owns it (a device
    /// made during a guest request and claimed by someone else). An unowned
    /// device passes, and a token with no device id has nothing to check.
    /// When the device store cannot answer, the refresh fails with
    /// [`RefreshError::DeviceStore`]: the check does not fail open.
    ///
    /// This closes the gap that setting a device's trust level leaves open:
    /// [`set_trust_level`](crate::device::DeviceStore::set_trust_level)
    /// changes the device row and touches no token, so a lost device's
    /// tokens keep refreshing until something revokes them.
    /// [`revoke_device`](crate::device::revoke_device) revokes the device
    /// and its tokens together; this check is the second line for tokens
    /// that escaped it, and the only one for a store that cannot revoke by
    /// device. It costs one device-store read per refresh, and the read is
    /// [`load_fresh`](crate::device::DeviceStore::load_fresh): a
    /// [`CachedDeviceStore`](crate::device::CachedDeviceStore) does not
    /// answer it from its cache, so a device revoked on another instance
    /// stops the next refresh and not the one after the cache's TTL.
    ///
    /// The check and the rotation are two store operations, so a device
    /// revoked between them is still rotated once: the child carries the
    /// same device id, so `revoke_device` revokes it when its insert landed
    /// before the revocation's statement, and the next device-checked
    /// refresh refuses it otherwise.
    ///
    /// # Example
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::device::{DeviceStore, DeviceTrustLevel};
    /// use axess_core::session::refresh::{
    ///     IssueRequest, Refresh, RefreshError, RefreshTokenConfig, issue_refresh_token,
    /// };
    ///
    /// # use axess_core::device::{DeviceLifecycleService, FingerprintHash, MemoryDeviceStore};
    /// # use axess_core::testing::{MemoryRefreshTokenStore, MockClock, MockRng};
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let tenant = axess_identity::testing::tenant("acme");
    /// # let user = axess_identity::testing::user("alice");
    /// # let now = MockClock::reference_time();
    /// # let clock = std::sync::Arc::new(MockClock::at(now));
    /// # let (config, rng) = (RefreshTokenConfig::default(), MockRng::new(1));
    /// # let devices = MemoryDeviceStore::new();
    /// # let tokens = MemoryRefreshTokenStore::new().with_clock(clock);
    /// # let fingerprint = FingerprintHash::from_bytes([1; 32]);
    /// # let new_id = || axess_identity::testing::device("laptop");
    /// # let laptop = DeviceLifecycleService::new(devices.clone())
    /// #     .ensure_device(&tenant, Some(&user), fingerprint, now, new_id)
    /// #     .await?;
    /// let request = IssueRequest {
    ///     user_id: &user,
    ///     tenant_id: &tenant,
    ///     device_info: None,
    ///     device_id: Some(laptop),
    ///     tenant_provider: None,
    /// };
    /// let (token, _) = issue_refresh_token(request, &config, &tokens, &rng, now).await?;
    ///
    /// // The closure loads the account and answers whether it may refresh.
    /// let (session, rotated) = Refresh::new(&token, &tenant, |_| async { true })
    ///     .device_store(&devices)
    ///     .run(&tokens, &config, &rng, now)
    ///     .await?;
    /// assert_eq!(session.device_id, Some(laptop));
    /// let (token, _) = rotated.ok_or("rotation is on by default")?;
    ///
    /// // The device's row is marked revoked, and its tokens are not.
    /// devices.set_trust_level(&tenant, &laptop, DeviceTrustLevel::Revoked, now).await?;
    ///
    /// let refused = Refresh::new(&token, &tenant, |_| async { true })
    ///     .device_store(&devices)
    ///     .run(&tokens, &config, &rng, now)
    ///     .await;
    /// assert!(matches!(refused, Err(RefreshError::DeviceRevoked)));
    /// # Ok(())
    /// # }
    /// ```
    pub fn device_store<D: DeviceStore>(
        self,
        devices: &'a D,
    ) -> Refresh<'a, F, DeviceCheckDecided> {
        self.device_gate(Box::new(CheckedAgainst(devices)))
    }
}
