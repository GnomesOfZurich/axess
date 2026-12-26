//! The checks [`Refresh::run`](super::Refresh::run) makes of a token before
//! it builds a session, each with the refusal it answers: the tenant, a
//! revocation, the expiry, the account status, the device, the device
//! binding and the device key.

#[cfg(feature = "device")]
use super::{DeviceGate, DeviceRefusal, Keyed};
#[cfg(feature = "device-keys")]
use super::{KeyBound, KeyGate, KeyRefusal};
use crate::authn::ids::{TenantId, UserId};
use crate::session::age::is_ahead;
use crate::session::refresh::device_binding;
#[cfg(feature = "device-keys")]
use crate::session::refresh::rotation::end_compromised_family;
use crate::session::refresh::rotation::{handle_revoked_reuse, warn_other_tenant};
use crate::session::refresh::{RefreshError, RefreshToken, RefreshTokenConfig, RefreshTokenStore};
use axess_clock::{Timestamp, Until};

/// A token of another tenant than the request's is indistinguishable from an
/// unknown one, and nothing is rotated or revoked on its behalf; the log
/// says so at warn.
pub(super) fn check_tenant<E>(
    record: &RefreshToken,
    tenant: Option<&TenantId>,
) -> Result<(), RefreshError<E>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    if let Some(tenant) = tenant
        && record.tenant_id != *tenant
    {
        warn_other_tenant(
            record,
            tenant,
            "a refresh presented a refresh token of another tenant; answered as not found",
        );
        return Err(RefreshError::NotFound);
    }
    Ok(())
}

/// A revoked token takes the reuse response before any other check, so
/// the compromise signal is never masked as an expiry, an inactive
/// account or a revoked device.
pub(super) async fn check_revoked<S: RefreshTokenStore>(
    record: &RefreshToken,
    store: &S,
    config: &RefreshTokenConfig,
    now: Timestamp,
) -> Result<(), RefreshError<S::Error>> {
    if record.revoked {
        return Err(handle_revoked_reuse(record, store, config, now).await);
    }
    Ok(())
}

/// An expired token is refused.
pub(super) fn check_expiry<E>(
    record: &RefreshToken,
    config: &RefreshTokenConfig,
    now: Timestamp,
) -> Result<(), RefreshError<E>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    if token_expired(record, config, now) {
        return Err(RefreshError::Expired);
    }
    Ok(())
}

/// The caller's account-status predicate refuses the refresh of an account
/// that may no longer log in.
pub(super) async fn check_status<E, FStat, Fut>(
    record: &RefreshToken,
    status: FStat,
) -> Result<(), RefreshError<E>>
where
    E: std::error::Error + Send + Sync + 'static,
    FStat: FnOnce(&UserId) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    if !status(&record.user_id).await {
        tracing::warn!(
            user_id = %record.user_id,
            "refresh refused; caller-supplied status check returned false"
        );
        return Err(RefreshError::AccountInactive);
    }
    Ok(())
}

/// A token that carries a device id is refused when the device gate, if the
/// refresh has one, refuses that device for the token's user. Answers
/// whether the gate found the device to hold a key.
#[cfg(feature = "device")]
pub(super) async fn check_device<E>(
    record: &RefreshToken,
    device: Option<&(dyn DeviceGate + '_)>,
) -> Result<Keyed, RefreshError<E>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    let (Some(device_id), Some(device)) = (record.device_id.as_ref(), device) else {
        return Ok(Keyed(false));
    };
    device
        .check(&record.tenant_id, device_id, &record.user_id)
        .await
        .map_err(|refusal| match refusal {
            DeviceRefusal::Revoked => RefreshError::DeviceRevoked,
            DeviceRefusal::OtherOwner => RefreshError::DeviceMismatch,
            DeviceRefusal::Store(message) => RefreshError::DeviceStore(message),
        })
}

/// A token whose device has a key refreshes only with a proof by that key.
/// A proof that is not the key's, or none at all, means the token is held
/// without the key: its family is revoked and the compromise hook runs, as
/// for a rotated-out token that comes back.
///
/// A refresh that was not given the key service cannot check the key: when
/// its device check found the device to hold one (`keyed`), the refresh is
/// refused by name and never builds an unbound session for it.
#[cfg(feature = "device-keys")]
pub(super) async fn check_key<S: RefreshTokenStore>(
    record: &RefreshToken,
    key: Option<&(dyn KeyGate + '_)>,
    keyed: Keyed,
    store: &S,
    now: Timestamp,
) -> Result<Option<KeyBound>, RefreshError<S::Error>> {
    let (Some(device_id), Some(key)) = (record.device_id.as_ref(), key) else {
        return match keyed {
            Keyed(true) => Err(RefreshError::KeyCheckMissing),
            Keyed(false) => Ok(None),
        };
    };
    match key.prove(&record.tenant_id, device_id, now).await {
        Ok(proven) => Ok(proven),
        Err(KeyRefusal::Required(challenge)) => Err(RefreshError::KeyProofRequired { challenge }),
        Err(KeyRefusal::Invalid) => {
            tracing::warn!(
                user_id = %record.user_id,
                "a refresh token of a keyed device was presented without its key; revoking \
                 the family (compromise signal)"
            );
            end_compromised_family(record, store).await;
            Err(RefreshError::KeyProofInvalid)
        }
        Err(KeyRefusal::Ended) => Err(RefreshError::DeviceRevoked),
        Err(KeyRefusal::Store(message)) => Err(RefreshError::DeviceStore(message)),
    }
}

/// A token that names a device, refreshed with neither the device store nor
/// the key service, is refused by name: nothing tells the refresh whether
/// the device holds a key, and the session it would build is bound to none.
/// [`Refresh::without_device_or_key_check`](super::Refresh::without_device_or_key_check)
/// is the named opt-out.
#[cfg(feature = "device-keys")]
pub(super) fn check_device_looked_at<E>(
    record: &RefreshToken,
    looked_at: bool,
    unchecked_device: bool,
) -> Result<(), RefreshError<E>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    if record.device_id.is_some() && !looked_at && !unchecked_device {
        return Err(RefreshError::KeyCheckMissing);
    }
    Ok(())
}

/// Device binding check: if the stored record has device info, the caller
/// must present a matching one. See `device_binding` for what is stored
/// and how it is compared. The value the replacement token stores comes
/// back with the verdict, so a token of an earlier release, or one bound
/// under the previous pepper, upgrades.
pub(super) fn check_binding<E>(
    record: &RefreshToken,
    device_info: Option<&str>,
    stored_under: Option<&[u8]>,
    config: &RefreshTokenConfig,
) -> Result<Option<String>, RefreshError<E>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    device_binding::verify(
        record,
        device_info,
        device_binding::Peppers {
            stored_under,
            current: config.pepper(),
        },
    )
    .map_err(|()| RefreshError::DeviceMismatch)
}

/// Whether `record` can no longer be refreshed at `now`: past its own
/// `expires_at`, or past the family's absolute
/// [`RefreshTokenConfig::max_lifetime`]. A family whose sign-in is dated
/// further ahead of `now` than two clocks may differ has spent an unknown
/// part of that lifetime and is taken for past it.
fn token_expired(record: &RefreshToken, config: &RefreshTokenConfig, now: Timestamp) -> bool {
    let signed_in_at = record.authenticated_at();
    Until::At(now) >= record.expires_at
        || config
            .lifetime_end(signed_in_at)
            .is_some_and(|end| now >= end)
        || (config.max_lifetime.is_some() && is_ahead(signed_in_at, now))
}
