//! The unit tests of `cascade.rs`.

use super::*;
use crate::device::store::MemoryDeviceStore;
use crate::device::types::{Device, DeviceBinding, FingerprintHash};

fn t(s: &str) -> TenantId {
    axess_identity::testing::tenant(s)
}

fn d(id: &str, fp: u8, tenant: &TenantId) -> Device {
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    Device {
        id: axess_identity::testing::device(id),
        tenant_id: *tenant,
        user_id: Some(axess_identity::testing::user("u")),
        trust_level: DeviceTrustLevel::Trusted,
        fingerprint_hash: FingerprintHash::from_bytes([fp; 32]),
        first_seen_at: now,
        last_seen_at: now,
        revoked_at: None,
        demoted_at: None,
        bindings: Vec::<DeviceBinding>::new(),
    }
}

#[tokio::test]
async fn cascade_revokes_all_targets_and_returns_count() {
    let store = MemoryDeviceStore::new();
    let tenant = t("tenant-1");
    let dev_a = d("dev-a", 0xaa, &tenant);
    let dev_b = d("dev-b", 0xbb, &tenant);
    store.save(&dev_a, crate::device::test_now()).await.unwrap();
    store.save(&dev_b, crate::device::test_now()).await.unwrap();

    let targets = vec![(tenant, dev_a.id), (tenant, dev_b.id)];
    let now = crate::device::store::whole_second(axess_clock::testing::MockClock::reference_time());
    let count = cascade_revoke_devices(&store, &targets, now).await;
    assert_eq!(count, 2);

    let after_a = store.load(&tenant, &dev_a.id).await.unwrap().unwrap();
    let after_b = store.load(&tenant, &dev_b.id).await.unwrap().unwrap();
    assert_eq!(after_a.trust_level, DeviceTrustLevel::Revoked);
    assert_eq!(after_b.trust_level, DeviceTrustLevel::Revoked);
    assert_eq!(after_a.revoked_at, Some(now));
    assert_eq!(after_b.revoked_at, Some(now));
}

#[tokio::test]
async fn cascade_skips_unknown_devices_without_aborting() {
    // The store has dev-a but not dev-b. The cascade must revoke
    // dev-a and log+continue past dev-b.
    let store = MemoryDeviceStore::new();
    let tenant = t("tenant-1");
    let dev_a = d("dev-a", 0xaa, &tenant);
    store.save(&dev_a, crate::device::test_now()).await.unwrap();

    let targets = vec![
        (tenant, dev_a.id),
        (tenant, axess_identity::testing::device("dev-missing")),
    ];
    let count = cascade_revoke_devices(
        &store,
        &targets,
        axess_clock::testing::MockClock::reference_time(),
    )
    .await;
    assert_eq!(count, 1, "only dev-a was actually present in the store");

    let after_a = store.load(&tenant, &dev_a.id).await.unwrap().unwrap();
    assert_eq!(after_a.trust_level, DeviceTrustLevel::Revoked);
}

#[tokio::test]
async fn cascade_handles_empty_target_list() {
    let store = MemoryDeviceStore::new();
    let count = cascade_revoke_devices::<MemoryDeviceStore>(
        &store,
        &[],
        axess_clock::testing::MockClock::reference_time(),
    )
    .await;
    assert_eq!(count, 0);
}

/// A store that breaks the family lookup's contract: it answers the devices
/// bound to the family in every tenant it lists, whatever tenant was asked.
/// Every other call goes to the store beneath.
#[derive(Clone)]
struct EveryTenantsFamilies {
    inner: MemoryDeviceStore,
    tenants: Vec<TenantId>,
}

impl DeviceStore for EveryTenantsFamilies {
    type Error = <MemoryDeviceStore as DeviceStore>::Error;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        MemoryDeviceStore::is_unreadable_row(error)
    }

    async fn load_fresh(&self, t: &TenantId, id: &DeviceId) -> Result<Option<Device>, Self::Error> {
        self.inner.load_fresh(t, id).await
    }
    async fn load(&self, t: &TenantId, id: &DeviceId) -> Result<Option<Device>, Self::Error> {
        self.inner.load(t, id).await
    }
    async fn find_by_fingerprint(
        &self,
        t: &TenantId,
        h: &FingerprintHash,
    ) -> Result<Option<Device>, Self::Error> {
        self.inner.find_by_fingerprint(t, h).await
    }
    async fn find_for_user(
        &self,
        t: &TenantId,
        u: &crate::authn::ids::UserId,
        limit: usize,
    ) -> Result<Vec<Device>, Self::Error> {
        self.inner.find_for_user(t, u, limit).await
    }
    async fn find_by_refresh_family(
        &self,
        _: &TenantId,
        family: &str,
    ) -> Result<Vec<Device>, Self::Error> {
        let mut found = Vec::new();
        for tenant in &self.tenants {
            found.extend(self.inner.find_by_refresh_family(tenant, family).await?);
        }
        Ok(found)
    }
    async fn find_ids_by_refresh_family(
        &self,
        _: &TenantId,
        family: &str,
    ) -> Result<Vec<DeviceId>, Self::Error> {
        let mut found = Vec::new();
        for tenant in &self.tenants {
            found.extend(
                self.inner
                    .find_ids_by_refresh_family(tenant, family)
                    .await?,
            );
        }
        Ok(found)
    }
    async fn save(&self, d: &Device, now: Timestamp) -> Result<(), Self::Error> {
        self.inner.save(d, now).await
    }
    async fn create_or_find(&self, d: &Device, now: Timestamp) -> Result<Device, Self::Error> {
        self.inner.create_or_find(d, now).await
    }
    async fn record_sighting(
        &self,
        t: &TenantId,
        id: &DeviceId,
        now: Timestamp,
    ) -> Result<DeviceTrustLevel, Self::Error> {
        self.inner.record_sighting(t, id, now).await
    }
    async fn set_trust_level(
        &self,
        t: &TenantId,
        id: &DeviceId,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> Result<(), Self::Error> {
        self.inner.set_trust_level(t, id, level, now).await
    }
    async fn set_trust_level_if(
        &self,
        t: &TenantId,
        id: &DeviceId,
        expected: DeviceTrustLevel,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> Result<crate::device::store::TrustTransition, Self::Error> {
        self.inner
            .set_trust_level_if(t, id, expected, level, now)
            .await
    }
    async fn replace_bindings(
        &self,
        t: &TenantId,
        id: &DeviceId,
        expected: &[DeviceBinding],
        bindings: &[DeviceBinding],
        now: Timestamp,
    ) -> Result<crate::device::store::BindingsUpdate, Self::Error> {
        self.inner
            .replace_bindings(t, id, expected, bindings, now)
            .await
    }
    async fn claim_owner(
        &self,
        t: &TenantId,
        id: &DeviceId,
        user: &crate::authn::ids::UserId,
        now: Timestamp,
    ) -> Result<crate::device::store::OwnerClaim, Self::Error> {
        self.inner.claim_owner(t, id, user, now).await
    }
    async fn delete(&self, t: &TenantId, id: &DeviceId) -> Result<(), Self::Error> {
        self.inner.delete(t, id).await
    }
    async fn sweep(
        &self,
        t: &TenantId,
        now: Timestamp,
    ) -> Result<crate::device::store::SweepCounts, Self::Error> {
        self.inner.sweep(t, now).await
    }
}

/// A device of `tenant` bound to the refresh family `family`.
fn in_family(id: &str, fp: u8, tenant: &TenantId, family: &str) -> Device {
    let mut device = d(id, fp, tenant);
    device.bindings = vec![DeviceBinding::Refresh {
        family_id: family.into(),
        issued_at: device.first_seen_at,
        last_used_at: device.first_seen_at,
    }];
    device
}

/// A family cascade for one tenant whose lookup also answers another
/// tenant's device bound to a family of the same name revokes only its own
/// tenant's device, leaves the other one as it was, and says so at `warn`.
#[tokio::test]
async fn a_family_cascade_leaves_a_device_of_another_tenant_alone() {
    use axess_testing::mock_tracing::TracingCapture;
    let (ours, theirs) = (t("tenant-1"), t("tenant-2"));
    let store = EveryTenantsFamilies {
        inner: MemoryDeviceStore::new(),
        tenants: vec![ours, theirs],
    };
    let own = in_family("dev-own", 0x11, &ours, "fam-shared");
    let foreign = in_family("dev-foreign", 0x12, &theirs, "fam-shared");
    let now = own.first_seen_at;
    store.save(&own, now).await.unwrap();
    store.save(&foreign, now).await.unwrap();
    let refresh = crate::testing::MemoryRefreshTokenStore::new();
    let capture = TracingCapture::install();

    let revoked =
        cascade_revoke_by_refresh_family_and_tokens(&store, &refresh, &ours, "fam-shared", now)
            .await
            .unwrap();

    assert_eq!(revoked, 1, "only the asked tenant's device is revoked");
    let own_after = store.load(&ours, &own.id).await.unwrap().unwrap();
    assert_eq!(own_after.trust_level, DeviceTrustLevel::Revoked);
    let foreign_after = store.load(&theirs, &foreign.id).await.unwrap().unwrap();
    assert_eq!(
        foreign_after.trust_level,
        DeviceTrustLevel::Trusted,
        "another tenant's device is left as it was"
    );
    assert!(
        capture.contains_at_level(tracing::Level::WARN, &foreign.id.to_string()),
        "the device left alone is named at warn: {:?}",
        capture.events()
    );
}
