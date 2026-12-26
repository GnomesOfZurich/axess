//! The unit tests of `cascade_store.rs`.

use super::*;
use crate::device::store::MemoryDeviceStore;
use crate::device::types::{Device, DeviceBinding, DeviceTrustLevel, FingerprintHash};
use crate::testing::MemoryRefreshTokenStore;
use axess_clock::testing::Shift;
use axess_rng::testing::MockRng;

fn token(rng: &MockRng, hash: &str, family: Option<TokenFamilyId>, dev: DeviceId) -> RefreshToken {
    let now = axess_clock::testing::MockClock::reference_time();
    RefreshToken {
        id: RefreshTokenId::new(rng),
        user_id: axess_identity::testing::user("u1"),
        tenant_id: axess_identity::testing::tenant("t1"),
        token_hash: hash.to_string(),
        issued_at: now,
        expires_at: axess_clock::Until::At(now.plus(axess_clock::SignedDuration::days(1))),
        revoked: false,
        device_info: None,
        family_id: family,
        device_id: Some(dev),
        authn_time: None,
        revoked_reason: None,
        revoked_at: None,
        tenant_provider: None,
    }
}

/// A compromised family revokes its devices and every other refresh
/// token those devices hold, whatever family they belong to.
#[tokio::test]
async fn a_compromise_revokes_the_devices_other_tokens_too() {
    let rng = MockRng::new(11);
    let tenant = axess_identity::testing::tenant("t1");
    let device_id = axess_identity::testing::device("dev-a");
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let devices = MemoryDeviceStore::new();
    devices
        .save(
            &Device {
                id: device_id,
                tenant_id: tenant,
                user_id: Some(axess_identity::testing::user("u1")),
                trust_level: DeviceTrustLevel::Trusted,
                fingerprint_hash: FingerprintHash::from_bytes([1; 32]),
                first_seen_at: now,
                last_seen_at: now,
                revoked_at: None,
                demoted_at: None,
                bindings: Vec::<DeviceBinding>::new(),
            },
            now,
        )
        .await
        .unwrap();
    let refresh = MemoryRefreshTokenStore::new();
    // A token of another family, on the same device.
    let other = token(&rng, "other", None, device_id);
    refresh.store_token(&other).await.unwrap();

    let clock: Arc<dyn Clock> = Arc::new(axess_clock::testing::MockClock::at(now));
    let store = CascadingRefreshStore::new(refresh.clone(), devices.clone(), clock);
    let family = TokenFamilyId::try_new(uuid::Uuid::from_u128(7).to_string()).unwrap();
    store
        .on_token_compromise(
            &axess_identity::testing::user("u1"),
            &family,
            &[(tenant, device_id)],
        )
        .await;

    let dev = devices.load(&tenant, &device_id).await.unwrap().unwrap();
    assert_eq!(dev.trust_level, DeviceTrustLevel::Revoked);
    let other = refresh.find_token("other").await.unwrap();
    assert!(
        other.is_none_or(|t| t.revoked),
        "the device's other refresh token must not stay usable"
    );
}

/// A device store that holds the one device `dev-held` of tenant `t1`.
async fn holding_one_device() -> MemoryDeviceStore {
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let devices = MemoryDeviceStore::new();
    devices
        .save(
            &Device {
                id: axess_identity::testing::device("dev-held"),
                tenant_id: axess_identity::testing::tenant("t1"),
                user_id: Some(axess_identity::testing::user("u1")),
                trust_level: DeviceTrustLevel::Trusted,
                fingerprint_hash: FingerprintHash::from_bytes([2; 32]),
                first_seen_at: now,
                last_seen_at: now,
                revoked_at: None,
                demoted_at: None,
                bindings: Vec::<DeviceBinding>::new(),
            },
            now,
        )
        .await
        .unwrap();
    devices
}

/// The decorator over `refresh` and `devices`, at the reference time,
/// counting on `recorder`.
fn cascading<R: RefreshTokenStore>(
    refresh: R,
    devices: MemoryDeviceStore,
    recorder: &Arc<crate::testing::RecordingMetrics>,
) -> CascadingRefreshStore<R, MemoryDeviceStore> {
    let clock: Arc<dyn Clock> = Arc::new(axess_clock::testing::MockClock::at_reference());
    CascadingRefreshStore::new(refresh, devices, clock)
        .with_metrics(crate::metrics::MetricSinks::noop().with_session(recorder.clone()))
}

/// A compromise of a family issued to the one device `device`.
async fn compromise_of<R, D>(store: &CascadingRefreshStore<R, D>, device: &str)
where
    R: RefreshTokenStore,
    D: DeviceStore,
{
    let family = TokenFamilyId::try_new(uuid::Uuid::from_u128(9).to_string()).unwrap();
    store
        .on_token_compromise(
            &axess_identity::testing::user("u1"),
            &family,
            &[(
                axess_identity::testing::tenant("t1"),
                axess_identity::testing::device(device),
            )],
        )
        .await;
}

/// A cascade whose refresh store cannot revoke by device leaves the
/// device's tokens live: it says so at `error`, with how many devices
/// it left, and counts them on the session concern of the sinks the
/// decorator was given.
#[tokio::test]
async fn a_cascade_that_leaves_a_device_live_is_logged_at_error_and_counted() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let recorder = Arc::new(crate::testing::RecordingMetrics::default());
    let store = cascading(
        NoDeviceIndex(MemoryRefreshTokenStore::new()),
        holding_one_device().await,
        &recorder,
    );

    compromise_of(&store, "dev-held").await;

    assert!(
        capture.contains_at_level(tracing::Level::ERROR, "left_live=1"),
        "{:?}",
        capture.events()
    );
    assert_eq!(
        recorder.calls(),
        vec![("device_cascade_shortfall", 1)],
        "one device left live"
    );
}

/// A device already gone from the device store, whose refresh tokens
/// are revoked, leaves nothing usable: no `error` line and no count.
#[tokio::test]
async fn a_device_already_gone_is_not_counted_as_left_live() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let recorder = Arc::new(crate::testing::RecordingMetrics::default());
    let store = cascading(
        MemoryRefreshTokenStore::new(),
        MemoryDeviceStore::new(),
        &recorder,
    );

    compromise_of(&store, "dev-gone").await;

    let errors: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .collect();
    assert!(errors.is_empty(), "nothing was left live: {errors:?}");
    assert_eq!(recorder.calls(), Vec::new(), "nothing was left live");
    assert!(
        capture.contains_at_level(tracing::Level::WARN, "gone=1"),
        "{:?}",
        capture.events()
    );
}

/// A refresh store with no revoke-by-device operation, over the
/// in-memory one.
#[derive(Clone)]
struct NoDeviceIndex(MemoryRefreshTokenStore);

impl RefreshTokenStore for NoDeviceIndex {
    type Error = <MemoryRefreshTokenStore as RefreshTokenStore>::Error;

    async fn store_token(&self, t: &RefreshToken) -> Result<(), Self::Error> {
        self.0.store_token(t).await
    }
    async fn find_token(&self, h: &str) -> Result<Option<RefreshToken>, Self::Error> {
        self.0.find_token(h).await
    }
    async fn revoke_token(&self, id: &RefreshTokenId) -> Result<(), Self::Error> {
        self.0.revoke_token(id).await
    }
    async fn revoke_user_tokens(&self, u: &UserId) -> Result<(), Self::Error> {
        self.0.revoke_user_tokens(u).await
    }
    async fn revoke_device_tokens(
        &self,
        _: &TenantId,
        _: &DeviceId,
    ) -> Result<DeviceTokenRevocation, Self::Error> {
        Ok(DeviceTokenRevocation::Unsupported)
    }
    async fn active_tokens(&self, u: &UserId) -> Result<Vec<RefreshToken>, Self::Error> {
        self.0.active_tokens(u).await
    }
    async fn revoke_family(&self, u: &UserId, f: &TokenFamilyId) -> Result<(), Self::Error> {
        self.0.revoke_family(u, f).await
    }
    async fn issue_capped(&self, t: &RefreshToken, max: usize) -> Result<(), Self::Error> {
        self.0.issue_capped(t, max).await
    }
    async fn rotate_token(
        &self,
        p: &RefreshTokenId,
        t: &RefreshToken,
    ) -> Result<RotationOutcome, Self::Error> {
        self.0.rotate_token(p, t).await
    }
}

/// A device already gone from the device store, whose refresh tokens could
/// not be revoked, is left live and not gone: its tokens still refresh, so
/// it is logged at `error` and counted.
#[tokio::test]
async fn a_device_already_gone_whose_tokens_stand_is_counted_as_left_live() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let recorder = Arc::new(crate::testing::RecordingMetrics::default());
    let store = cascading(
        NoDeviceIndex(MemoryRefreshTokenStore::new()),
        MemoryDeviceStore::new(),
        &recorder,
    );

    compromise_of(&store, "dev-gone").await;

    assert!(
        capture.contains_at_level(tracing::Level::ERROR, "left_live=1"),
        "{:?}",
        capture.events()
    );
    assert_eq!(
        recorder.calls(),
        vec![("device_cascade_shortfall", 1)],
        "the tokens of the device still refresh"
    );
}
