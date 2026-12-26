//! Cascade primitives: operations that span the device subsystem and
//! adjacent crates (refresh tokens, sessions) and revoke or invalidate
//! devices in response to upstream events.
//!
//! Lives outside the refresh-token path so a single
//! [`DeviceStore`] reference can serve every cascade trigger
//! (refresh-token-family compromise, admin-driven revocation, GDPR
//! Art 17 erasure) without each path having to plumb its own
//! `DeviceStore` generic.

use crate::authn::ids::{DeviceId, TenantId};
use crate::device::store::DeviceStore;
use crate::device::types::DeviceTrustLevel;
use crate::session::refresh::{DeviceTokenRevocation, RefreshTokenStore};
use axess_clock::Timestamp;

/// Why [`revoke_device`] could not finish. Either failure leaves the other
/// half done, so the call is safe to repeat.
#[derive(Debug, thiserror::Error)]
pub enum RevokeDeviceError<DE, RE>
where
    DE: std::error::Error + Send + Sync + 'static,
    RE: std::error::Error + Send + Sync + 'static,
{
    /// The device store could not mark the device revoked (a missing device
    /// is among the causes). The tokens were still revoked, unless that
    /// half failed too: this variant is returned first and does not say.
    #[error("device revocation failed: {0}")]
    Device(#[source] DE),

    /// The refresh-token store failed while revoking the device's tokens.
    /// The device is marked revoked.
    #[error("revoking the device's refresh tokens failed: {0}")]
    Tokens(#[source] RE),

    /// The refresh-token store has no revoke-by-device operation (see
    /// [`RefreshTokenStore::revoke_device_tokens`]); the device is marked
    /// revoked and its tokens are untouched. Check the device on refresh
    /// with
    /// [`Refresh::device_store`](crate::session::refresh::Refresh::device_store)
    /// or implement the method.
    #[error("the refresh-token store cannot revoke tokens by device")]
    TokensUnsupported,
}

/// Revoke a device and the refresh tokens issued to it.
///
/// Marks the device [`DeviceTrustLevel::Revoked`] and then revokes every
/// token whose `device_id` is `device_id` in `tenant_id`, whatever user or
/// family it belongs to. Setting the trust level alone does neither: it
/// changes the device row and leaves its tokens refreshing. This is the one
/// call that means "revoke this device".
///
/// Both halves are attempted even if the first fails, so a device whose row
/// is already gone still has its tokens revoked, and the first failure is
/// returned. Returns the number of tokens revoked.
///
/// Sessions already issued to the device are not touched: a session ends
/// at its own expiry or when it is revoked through the session registry (end
/// the user's sessions with it when the device is lost). Checking the trust
/// level of the device a request names finds nothing under
/// [`LifecycleDeviceResolver`](super::lifecycle_resolver::LifecycleDeviceResolver):
/// a revoked device is not recognised, and the session's next request carries
/// a new `Unknown` device, which a rule that asks for a `Trusted` one
/// refuses. An instance that holds the row in a
/// [`CachedDeviceStore`](super::cache::CachedDeviceStore) still recognises the
/// device until that copy expires. A session bound to the
/// device's key stops being served once its last proof runs out: the
/// revoked device refreshes none, and a request proof is refused at once.
///
/// # Example
///
#[cfg_attr(feature = "testing", doc = "```")]
#[cfg_attr(not(feature = "testing"), doc = "```ignore")]
/// use axess_core::device::revoke_device;
///
/// # use axess_core::session::refresh::{
/// #     IssueRequest, Refresh, RefreshError, RefreshTokenConfig, issue_refresh_token,
/// # };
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
/// # let new_id = || axess_identity::testing::device("laptop");
/// # let laptop = DeviceLifecycleService::new(devices.clone())
/// #     .ensure_device(&tenant, Some(&user), FingerprintHash::from_bytes([1; 32]), now, new_id)
/// #     .await?;
/// # let new_id = || axess_identity::testing::device("phone");
/// # let phone = DeviceLifecycleService::new(devices.clone())
/// #     .ensure_device(&tenant, Some(&user), FingerprintHash::from_bytes([2; 32]), now, new_id)
/// #     .await?;
/// # let mut issued = Vec::new();
/// # for device in [laptop, phone] {
/// #     let request = IssueRequest {
/// #         user_id: &user, tenant_id: &tenant, device_info: None, device_id: Some(device),
/// #         tenant_provider: None,
/// #     };
/// #     issued.push(issue_refresh_token(request, &config, &tokens, &rng, now).await?.0);
/// # }
/// # let (laptop_token, phone_token) = (&issued[0], &issued[1]);
/// // The laptop is lost. One refresh token was issued to it.
/// let revoked = revoke_device(&devices, &tokens, &tenant, &laptop, now).await?;
/// assert_eq!(revoked, 1);
///
/// let refresh = async |token: &str| {
///     Refresh::new(token, &tenant, |_| async { true })
///         .device_store(&devices)
///         .run(&tokens, &config, &rng, now)
///         .await
/// };
/// assert!(matches!(refresh(laptop_token).await, Err(RefreshError::Revoked)));
/// // The user's phone stays signed in.
/// assert!(refresh(phone_token).await.is_ok());
/// # Ok(())
/// # }
/// ```
pub async fn revoke_device<D, R>(
    device_store: &D,
    refresh_store: &R,
    tenant_id: &TenantId,
    device_id: &DeviceId,
    now: Timestamp,
) -> Result<u64, RevokeDeviceError<D::Error, R::Error>>
where
    D: DeviceStore,
    R: RefreshTokenStore,
{
    let (device, tokens) =
        revoke_both_halves(device_store, refresh_store, tenant_id, device_id, now).await;
    first_failure(device, tokens)
}

/// The two halves of [`revoke_device`], each attempted whatever the other
/// answers.
async fn revoke_both_halves<D, R>(
    device_store: &D,
    refresh_store: &R,
    tenant_id: &TenantId,
    device_id: &DeviceId,
    now: Timestamp,
) -> (
    Result<(), D::Error>,
    Result<DeviceTokenRevocation, R::Error>,
)
where
    D: DeviceStore,
    R: RefreshTokenStore,
{
    let device = device_store
        .set_trust_level(tenant_id, device_id, DeviceTrustLevel::Revoked, now)
        .await;
    let tokens = refresh_store
        .revoke_device_tokens(tenant_id, device_id)
        .await;
    (device, tokens)
}

/// [`revoke_device`]'s answer from its two halves: the number of tokens
/// revoked, or the first failure.
fn first_failure<DE, RE>(
    device: Result<(), DE>,
    tokens: Result<DeviceTokenRevocation, RE>,
) -> Result<u64, RevokeDeviceError<DE, RE>>
where
    DE: std::error::Error + Send + Sync + 'static,
    RE: std::error::Error + Send + Sync + 'static,
{
    device.map_err(RevokeDeviceError::Device)?;
    match tokens.map_err(RevokeDeviceError::Tokens)? {
        DeviceTokenRevocation::Revoked { tokens } => Ok(tokens),
        DeviceTokenRevocation::Unsupported => Err(RevokeDeviceError::TokensUnsupported),
    }
}

/// Transition a list of devices to [`DeviceTrustLevel::Revoked`].
///
/// The device-only step of [`cascade_revoke_devices_and_tokens`], which is
/// what a refresh-token-store override of
/// [`RefreshTokenStore::on_token_compromise`] calls: this one leaves the
/// refresh tokens bound to the devices as they are.
/// Each `(tenant, device)` pair triggers an independent
/// [`DeviceStore::set_trust_level`] call; per-target failures are logged
/// at `warn` level and do not abort the overall cascade. The
/// compromise signal is treated as critical-but-best-effort, mirroring
/// how [`Refresh::run`](crate::session::refresh::Refresh::run)
/// proceeds with the family revocation even if device-side gathering
/// hit an error.
///
/// Returns the count of targets the underlying [`DeviceStore`] reported
/// as successfully revoked (i.e. did not return an error). The count is
/// upper-bounded by `targets.len()`; a target whose row no longer exists
/// is an error from the store and is not counted.
///
/// # Idempotency
///
/// Re-revoking a device that is already
/// [`DeviceTrustLevel::Revoked`] is a no-op at the trust-level layer
/// (the store keeps the row's first `revoked_at`). Idempotency at the
/// audit-event level (do not emit duplicate `DeviceRevoked` events) is
/// the responsibility of the audit-event integration.
pub async fn cascade_revoke_devices<D: DeviceStore>(
    device_store: &D,
    targets: &[(TenantId, DeviceId)],
    now: Timestamp,
) -> u64 {
    let mut revoked = 0u64;
    for (tenant_id, device_id) in targets {
        match device_store
            .set_trust_level(tenant_id, device_id, DeviceTrustLevel::Revoked, now)
            .await
        {
            Ok(()) => revoked += 1,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    %tenant_id,
                    %device_id,
                    "cascade_revoke_devices: per-target revoke failed; continuing"
                );
            }
        }
    }
    revoked
}

/// Revoke each device in `targets` and the refresh tokens issued to it, as
/// [`revoke_device`] does for one. This is what to call from
/// [`RefreshTokenStore::on_token_compromise`]: it is what
/// [`CascadingRefreshStore`](crate::device::CascadingRefreshStore) runs, so a
/// store that wires it by hand revokes as much as the decorator.
///
/// A failure on one target is logged at `warn` and does not stop the others.
/// Returns the number of targets whose device and tokens were both revoked.
/// A refresh store that cannot revoke tokens
/// ([`DeviceTokenRevocation::Unsupported`]) fails every target; use
/// [`cascade_revoke_devices`] there.
pub async fn cascade_revoke_devices_and_tokens<D, R>(
    device_store: &D,
    refresh_store: &R,
    targets: &[(TenantId, DeviceId)],
    now: Timestamp,
) -> u64
where
    D: DeviceStore,
    R: RefreshTokenStore,
{
    cascade_and_tally(device_store, refresh_store, targets, now)
        .await
        .revoked
}

/// What became of the devices a cascade was given.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CascadeTally {
    /// Devices marked revoked whose tokens were revoked.
    pub(crate) revoked: u64,
    /// Devices whose row was already gone and whose tokens were revoked:
    /// nothing of them is left usable.
    pub(crate) gone: u64,
    /// Devices of which something may still be usable: the row could not
    /// be marked revoked and still stands, or the tokens were not revoked.
    pub(crate) left_live: u64,
}

/// Revoke each device in `targets` and its tokens, as
/// [`cascade_revoke_devices_and_tokens`] does, and say what became of each.
///
/// A device whose trust write failed is read again when its tokens were
/// revoked: a row that is gone (evicted, erased or deleted since the
/// family was issued) leaves nothing live and counts as gone, not as left
/// live. A read that fails counts as left live.
pub(crate) async fn cascade_and_tally<D, R>(
    device_store: &D,
    refresh_store: &R,
    targets: &[(TenantId, DeviceId)],
    now: Timestamp,
) -> CascadeTally
where
    D: DeviceStore,
    R: RefreshTokenStore,
{
    let mut tally = CascadeTally::default();
    for (tenant_id, device_id) in targets {
        let (device, tokens) =
            revoke_both_halves(device_store, refresh_store, tenant_id, device_id, now).await;
        let tokens_revoked = matches!(tokens, Ok(DeviceTokenRevocation::Revoked { .. }));
        let outcome = first_failure(device, tokens);
        let gone = match &outcome {
            Err(RevokeDeviceError::Device(_)) if tokens_revoked => matches!(
                device_store.load_fresh(tenant_id, device_id).await,
                Ok(None)
            ),
            _ => false,
        };
        match outcome {
            Ok(_) => tally.revoked += 1,
            Err(e) if gone => {
                tracing::warn!(
                    error = %e,
                    %tenant_id,
                    %device_id,
                    "cascade_revoke_devices_and_tokens: the device is gone and its refresh tokens are revoked"
                );
                tally.gone += 1;
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    %tenant_id,
                    %device_id,
                    "cascade_revoke_devices_and_tokens: per-target revoke failed; continuing"
                );
                tally.left_live += 1;
            }
        }
    }
    tally
}

/// Revoke every device bound to a given refresh-token family, and every
/// refresh token bound to those devices.
///
/// Composes [`DeviceStore::find_ids_by_refresh_family`] +
/// [`cascade_revoke_devices_and_tokens`], for a caller that knows a
/// compromised family and not its devices. A token of another family issued to the
/// same device is revoked with it, so the thief holding a second family on
/// the device does not keep access.
///
/// It finds only devices the application recorded the family on, as a
/// [`DeviceBinding::Refresh`](crate::device::DeviceBinding::Refresh): the
/// library writes none. A family recorded on no device revokes nothing,
/// answers `Ok(0)` and is named in a `warn` line. The hook
/// [`RefreshTokenStore::on_token_compromise`] needs no such record: its
/// `compromised_devices` come from the tokens, for
/// [`cascade_revoke_devices_and_tokens`], and that is what
/// [`CascadingRefreshStore`](crate::device::CascadingRefreshStore) runs.
///
/// Only devices of `tenant_id` are acted on: the id of another tenant's
/// device, answered against the lookup's contract, names no device of this
/// tenant, so that device is left as it is and the id is logged. A device
/// whose row the store does not read is named with the rest, and revoked
/// where the store can revoke it unread; where it cannot, the store's error
/// is logged and the device is not counted.
///
/// Returns `Ok(count)`, the number of devices whose row and tokens were both
/// revoked. A lookup error is propagated; a failure on one device is logged
/// and counted as a miss. A refresh store that cannot revoke by device
/// ([`DeviceTokenRevocation::Unsupported`]) fails every device; compose
/// [`DeviceStore::find_ids_by_refresh_family`] with [`cascade_revoke_devices`]
/// there, knowing the tokens of the devices' other families stay live.
/// `family_id` is a `&str` rather than
/// [`TokenFamilyId`](crate::session::refresh::TokenFamilyId) to keep the
/// device subsystem free of a refresh-token-store import.
pub async fn cascade_revoke_by_refresh_family_and_tokens<D, R>(
    device_store: &D,
    refresh_store: &R,
    tenant_id: &TenantId,
    family_id: &str,
    now: Timestamp,
) -> Result<u64, D::Error>
where
    D: DeviceStore,
    R: RefreshTokenStore,
{
    let targets: Vec<(TenantId, DeviceId)> = device_store
        .find_ids_by_refresh_family(tenant_id, family_id)
        .await?
        .into_iter()
        .map(|id| (*tenant_id, id))
        .collect();
    if targets.is_empty() {
        tracing::warn!(
            %tenant_id,
            family_id,
            "no device records the compromised refresh family; no device was revoked"
        );
    }
    Ok(cascade_revoke_devices_and_tokens(device_store, refresh_store, &targets, now).await)
}

#[cfg(test)]
mod tests;
