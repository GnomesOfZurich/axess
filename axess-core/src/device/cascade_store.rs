//! [`CascadingRefreshStore`]: a refresh-token store that revokes the linked
//! devices when a token family is compromised.

use std::sync::Arc;

use axess_clock::Clock;

use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::cascade::cascade_and_tally;
use crate::device::store::DeviceStore;
use crate::metrics::{MetricSinks, NoopMetrics, SessionMetrics};
use crate::session::refresh::{
    DeviceTokenRevocation, RefreshToken, RefreshTokenId, RefreshTokenStore, RotationOutcome,
    TokenFamilyId,
};

/// Wraps a [`RefreshTokenStore`] so that a compromised token family also
/// revokes the devices it was issued to.
///
/// The default
/// [`on_token_compromise`](RefreshTokenStore::on_token_compromise) only logs,
/// because a refresh store has no device store to act on. This decorator
/// holds one: when reuse of a rotated-out token is detected it runs
/// [`cascade_revoke_devices_and_tokens`](crate::device::cascade::cascade_revoke_devices_and_tokens) on each device the refresh functions collected (the
/// device and every refresh token it holds), then calls the wrapped store's own hook (so an alerting
/// override there still fires). Everything else is forwarded unchanged.
///
/// A failure to revoke one device is logged and does not stop the others,
/// as in [`cascade_revoke_devices`](crate::device::cascade_revoke_devices); the compromise hook cannot fail the
/// refresh that detected the reuse, which has already refused it. A
/// compromise that leaves any of its devices live (the device, its refresh
/// tokens or both) is logged at `error` with how many it left, and counted
/// by [`SessionMetrics::device_cascade_shortfall`] on the sinks
/// [`with_metrics`](Self::with_metrics) gives: that is the event to alert on.
/// A device whose row is already gone (evicted, erased or deleted) and whose
/// refresh tokens were revoked leaves nothing usable, so it is not counted
/// as left live.
#[derive(Clone)]
pub struct CascadingRefreshStore<R, D> {
    refresh: R,
    devices: D,
    clock: Arc<dyn Clock>,
    metrics: Arc<dyn SessionMetrics>,
}

impl<R, D> CascadingRefreshStore<R, D>
where
    R: RefreshTokenStore,
    D: DeviceStore,
{
    /// Wrap `refresh`; devices are revoked in `devices` at the time `clock`
    /// reports.
    pub fn new(refresh: R, devices: D, clock: Arc<dyn Clock>) -> Self {
        Self {
            refresh,
            devices,
            clock,
            metrics: Arc::new(NoopMetrics),
        }
    }

    /// Count a compromise that leaves devices live on the session concern
    /// of `metrics`
    /// ([`SessionMetrics::device_cascade_shortfall`]).
    pub fn with_metrics(mut self, metrics: MetricSinks) -> Self {
        self.metrics = metrics.session.clone();
        self
    }
}

impl<R, D> RefreshTokenStore for CascadingRefreshStore<R, D>
where
    R: RefreshTokenStore,
    D: DeviceStore,
{
    type Error = R::Error;

    fn store_token(
        &self,
        token: &RefreshToken,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.refresh.store_token(token)
    }

    fn find_token(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = Result<Option<RefreshToken>, Self::Error>> + Send {
        self.refresh.find_token(token_hash)
    }

    fn revoke_token(
        &self,
        token_id: &RefreshTokenId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.refresh.revoke_token(token_id)
    }

    fn revoke_user_tokens(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.refresh.revoke_user_tokens(user_id)
    }

    fn revoke_device_tokens(
        &self,
        tenant_id: &TenantId,
        device_id: &DeviceId,
    ) -> impl Future<Output = Result<DeviceTokenRevocation, Self::Error>> + Send {
        self.refresh.revoke_device_tokens(tenant_id, device_id)
    }

    fn active_tokens(
        &self,
        user_id: &UserId,
    ) -> impl Future<Output = Result<Vec<RefreshToken>, Self::Error>> + Send {
        self.refresh.active_tokens(user_id)
    }

    fn revoke_family(
        &self,
        user_id: &UserId,
        family_id: &TokenFamilyId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.refresh.revoke_family(user_id, family_id)
    }

    fn issue_capped(
        &self,
        new_token: &RefreshToken,
        max_per_user: usize,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.refresh.issue_capped(new_token, max_per_user)
    }

    fn rotate_token(
        &self,
        parent_id: &RefreshTokenId,
        new_token: &RefreshToken,
    ) -> impl Future<Output = Result<RotationOutcome, Self::Error>> + Send {
        self.refresh.rotate_token(parent_id, new_token)
    }

    fn on_token_compromise(
        &self,
        user_id: &UserId,
        family_id: &TokenFamilyId,
        compromised_devices: &[(TenantId, DeviceId)],
    ) -> impl Future<Output = ()> + Send {
        let now = self.clock.now();
        async move {
            let tally =
                cascade_and_tally(&self.devices, &self.refresh, compromised_devices, now).await;
            let devices = compromised_devices.len();
            let (revoked, gone, left_live) = (tally.revoked, tally.gone, tally.left_live);
            if left_live == 0 {
                tracing::warn!(
                    %user_id,
                    %family_id,
                    devices,
                    revoked,
                    gone,
                    "refresh token compromise: linked devices revoked"
                );
            } else {
                tracing::error!(
                    %user_id,
                    %family_id,
                    devices,
                    revoked,
                    gone,
                    left_live,
                    "refresh token compromise: linked devices left live, whose devices or refresh tokens may still be usable"
                );
                self.metrics.device_cascade_shortfall(left_live);
            }
            self.refresh
                .on_token_compromise(user_id, family_id, compromised_devices)
                .await;
        }
    }
}

#[cfg(all(test, feature = "testing"))]
mod tests;
