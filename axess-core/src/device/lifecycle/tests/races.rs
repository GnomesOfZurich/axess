//! A revocation that lands between the lifecycle's read and its write.
//!
//! [`AfterLoad`] wraps any store and runs a hook once, right after a
//! `load` has read its row and before it returns: the exact window in
//! which a concurrent request can revoke the device the caller is about
//! to promote or bind to. It also counts the loads made through it, can
//! hand back a user's devices in the reverse of the documented order, and
//! can refuse a delete.

use super::*;
use crate::device::store::{
    BindingsUpdate, MemoryDeviceStore, OwnerClaim, SweepCounts, TrustTransition,
};
use crate::device::types::DeviceBinding;
use axess_clock::Timestamp;
use axess_clock::testing::Shift;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The operation name and `now` of one store write.
pub(crate) type WriteTime = (&'static str, Timestamp);

pub(crate) type Hook = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Delegates every operation to `inner`; the hook fires once after a load.
pub(crate) struct AfterLoad<S: DeviceStore> {
    pub(crate) inner: S,
    hook: Arc<Mutex<Option<Hook>>>,
    /// Fires once after a `find_by_fingerprint` or
    /// `find_by_fingerprint_for_user` has read its answer and before it
    /// returns: the window between the lifecycle's lookup and its create or
    /// sighting, in which a competing first sighting or a revocation can land.
    find_hook: Arc<Mutex<Option<Hook>>>,
    /// The `now` each write (`save`, `replace_bindings`, `claim_owner`) was
    /// given, in call order.
    pub(crate) write_times: Arc<Mutex<Vec<WriteTime>>>,
    /// How many `load` calls were made through this store.
    pub(crate) loads: Arc<AtomicUsize>,
    /// Whether `find_for_user` answers oldest-sighted first, the reverse of
    /// the order the trait documents.
    reversed_windows: Arc<AtomicBool>,
    /// The error the next `delete` answers with, in place of deleting.
    refused_delete: Arc<Mutex<Option<S::Error>>>,
    /// The error the next `load` answers with, in place of reading.
    refused_load: Arc<Mutex<Option<S::Error>>>,
}

/// Written out because a derive would require `S::Error: Clone`: every
/// field but `inner` is shared state behind an `Arc`, so a clone sees the
/// same hooks, counters and refused delete as the original.
impl<S: DeviceStore> Clone for AfterLoad<S> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            hook: Arc::clone(&self.hook),
            find_hook: Arc::clone(&self.find_hook),
            write_times: Arc::clone(&self.write_times),
            loads: Arc::clone(&self.loads),
            reversed_windows: Arc::clone(&self.reversed_windows),
            refused_delete: Arc::clone(&self.refused_delete),
            refused_load: Arc::clone(&self.refused_load),
        }
    }
}

impl<S: DeviceStore> AfterLoad<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            hook: Arc::new(Mutex::new(None)),
            find_hook: Arc::new(Mutex::new(None)),
            write_times: Arc::new(Mutex::new(Vec::new())),
            loads: Arc::new(AtomicUsize::new(0)),
            reversed_windows: Arc::new(AtomicBool::new(false)),
            refused_delete: Arc::new(Mutex::new(None)),
            refused_load: Arc::new(Mutex::new(None)),
        }
    }

    /// The next `delete` deletes nothing and answers `error`.
    pub(crate) fn refuse_next_delete(&self, error: S::Error) {
        *self.refused_delete.lock().unwrap() = Some(error);
    }

    /// The next `load` reads nothing and answers `error`.
    pub(crate) fn refuse_next_load(&self, error: S::Error) {
        *self.refused_load.lock().unwrap() = Some(error);
    }

    /// From now on `find_for_user` answers oldest-sighted first: a store
    /// that does not keep the order the trait documents.
    pub(crate) fn reverse_windows(&self) {
        self.reversed_windows.store(true, Ordering::SeqCst);
    }

    /// Arm the hook that runs after the next fingerprint lookup's answer.
    pub(crate) fn after_next_find(&self, hook: Hook) {
        *self.find_hook.lock().unwrap() = Some(hook);
    }

    /// Arm the hook: `revoke` the device the next time it is loaded.
    pub(crate) fn revoke_after_next_load(&self, tenant: TenantId, id: DeviceId, now: Timestamp) {
        let inner = self.inner.clone();
        *self.hook.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                inner
                    .set_trust_level(&tenant, &id, DeviceTrustLevel::Revoked, now)
                    .await
                    .unwrap();
            })
        }));
    }

    /// Arm the hook: `user` claims the device the next time it is loaded,
    /// i.e. after the caller has read it as having no owner.
    pub(crate) fn claim_after_next_load(
        &self,
        tenant: TenantId,
        id: DeviceId,
        user: UserId,
        now: Timestamp,
    ) {
        let inner = self.inner.clone();
        *self.hook.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                let claim = inner.claim_owner(&tenant, &id, &user, now).await.unwrap();
                assert!(matches!(claim, OwnerClaim::Claimed), "the rival's claim");
            })
        }));
    }

    /// Arm the hook: another editor appends `binding` to the device the next
    /// time it is loaded, i.e. after the caller has read the old bindings.
    #[cfg(feature = "fido2")]
    pub(crate) fn add_binding_after_next_load(
        &self,
        tenant: TenantId,
        id: DeviceId,
        binding: DeviceBinding,
    ) {
        let inner = self.inner.clone();
        *self.hook.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                let mut bindings = inner.load(&tenant, &id).await.unwrap().unwrap().bindings;
                let before = bindings.clone();
                bindings.push(binding);
                let done = inner
                    .replace_bindings(&tenant, &id, &before, &bindings, crate::device::test_now())
                    .await
                    .unwrap();
                assert_eq!(done, BindingsUpdate::Written);
            })
        }));
    }
}

impl<S: DeviceStore> DeviceStore for AfterLoad<S> {
    type Error = S::Error;

    fn is_unreadable_row(error: &Self::Error) -> bool {
        S::is_unreadable_row(error)
    }

    async fn load_fresh(&self, t: &TenantId, id: &DeviceId) -> Result<Option<Device>, Self::Error> {
        self.inner.load_fresh(t, id).await
    }

    async fn load(&self, t: &TenantId, id: &DeviceId) -> Result<Option<Device>, Self::Error> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        let refused = self.refused_load.lock().unwrap().take();
        if let Some(error) = refused {
            return Err(error);
        }
        let row = self.inner.load(t, id).await?;
        let hook = self.hook.lock().unwrap().take();
        if let Some(h) = hook {
            h().await;
        }
        Ok(row)
    }
    async fn find_by_fingerprint(
        &self,
        t: &TenantId,
        h: &FingerprintHash,
    ) -> Result<Option<Device>, Self::Error> {
        let row = self.inner.find_by_fingerprint(t, h).await?;
        let hook = self.find_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook().await;
        }
        Ok(row)
    }
    async fn find_by_fingerprint_for_user(
        &self,
        t: &TenantId,
        u: &UserId,
        h: &FingerprintHash,
    ) -> Result<Option<Device>, Self::Error> {
        let row = self.inner.find_by_fingerprint_for_user(t, u, h).await?;
        let hook = self.find_hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook().await;
        }
        Ok(row)
    }
    async fn find_for_user(
        &self,
        t: &TenantId,
        u: &UserId,
        limit: usize,
    ) -> Result<Vec<Device>, Self::Error> {
        let mut rows = self.inner.find_for_user(t, u, limit).await?;
        if self.reversed_windows.load(Ordering::SeqCst) {
            rows.reverse();
        }
        Ok(rows)
    }
    fn find_ids_by_refresh_family(
        &self,
        t: &TenantId,
        f: &str,
    ) -> impl Future<Output = Result<Vec<DeviceId>, Self::Error>> + Send {
        self.inner.find_ids_by_refresh_family(t, f)
    }
    fn find_by_refresh_family(
        &self,
        t: &TenantId,
        f: &str,
    ) -> impl Future<Output = Result<Vec<Device>, Self::Error>> + Send {
        self.inner.find_by_refresh_family(t, f)
    }
    fn save(
        &self,
        d: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.write_times.lock().unwrap().push(("save", now));
        self.inner.save(d, now)
    }
    fn create_or_find(
        &self,
        d: &Device,
        now: Timestamp,
    ) -> impl Future<Output = Result<Device, Self::Error>> + Send {
        self.write_times
            .lock()
            .unwrap()
            .push(("create_or_find", now));
        self.inner.create_or_find(d, now)
    }
    fn record_sighting(
        &self,
        t: &TenantId,
        id: &DeviceId,
        now: Timestamp,
    ) -> impl Future<Output = Result<DeviceTrustLevel, Self::Error>> + Send {
        self.inner.record_sighting(t, id, now)
    }
    fn set_trust_level(
        &self,
        t: &TenantId,
        id: &DeviceId,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.set_trust_level(t, id, level, now)
    }
    fn set_trust_level_if(
        &self,
        t: &TenantId,
        id: &DeviceId,
        expected: DeviceTrustLevel,
        level: DeviceTrustLevel,
        now: Timestamp,
    ) -> impl Future<Output = Result<TrustTransition, Self::Error>> + Send {
        self.inner.set_trust_level_if(t, id, expected, level, now)
    }
    fn replace_bindings(
        &self,
        t: &TenantId,
        id: &DeviceId,
        expected: &[DeviceBinding],
        bindings: &[DeviceBinding],
        now: Timestamp,
    ) -> impl Future<Output = Result<BindingsUpdate, Self::Error>> + Send {
        self.write_times
            .lock()
            .unwrap()
            .push(("replace_bindings", now));
        self.inner.replace_bindings(t, id, expected, bindings, now)
    }
    fn claim_owner(
        &self,
        t: &TenantId,
        id: &DeviceId,
        user: &UserId,
        now: Timestamp,
    ) -> impl Future<Output = Result<OwnerClaim, Self::Error>> + Send {
        self.write_times.lock().unwrap().push(("claim_owner", now));
        self.inner.claim_owner(t, id, user, now)
    }
    fn delete(
        &self,
        t: &TenantId,
        id: &DeviceId,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        let refused = self.refused_delete.lock().unwrap().take();
        let delete = self.inner.delete(t, id);
        async move {
            match refused {
                Some(error) => Err(error),
                None => delete.await,
            }
        }
    }
    fn sweep(
        &self,
        t: &TenantId,
        now: Timestamp,
    ) -> impl Future<Output = Result<SweepCounts, Self::Error>> + Send {
        self.inner.sweep(t, now)
    }
}

fn at() -> Timestamp {
    Timestamp::from_utc(2026, 1, 1, 9, 0, 0).unwrap()
}

fn tenant() -> TenantId {
    crate::authn::ids::testing::tenant("tenant-1")
}

fn device_id() -> DeviceId {
    crate::authn::ids::testing::device("device-1")
}

/// Device `id` of tenant-1, proven by its owner, user-1.
#[cfg(feature = "fido2")]
fn owned(id: DeviceId) -> UserDevice {
    UserDevice::for_tests(
        tenant(),
        crate::authn::ids::testing::user("user-1"),
        ProvenDevice::for_tests(id),
    )
}

/// An Unknown device owned by a user, with its fingerprint.
async fn unknown_device<S: DeviceStore>(store: &S) {
    let device = Device {
        id: device_id(),
        tenant_id: tenant(),
        user_id: Some(crate::authn::ids::testing::user("user-1")),
        trust_level: DeviceTrustLevel::Unknown,
        fingerprint_hash: FingerprintHash::from_bytes([3u8; 32]),
        first_seen_at: at(),
        last_seen_at: at(),
        revoked_at: None,
        demoted_at: None,
        bindings: Vec::new(),
    };
    store
        .save(&device, crate::device::test_now())
        .await
        .unwrap();
}

/// The promotion that loses to a revocation must report Revoked and leave
/// the revocation, and its timestamp, in place.
async fn promotion_never_undoes_a_revocation<S: DeviceStore>(store: S) {
    let racing = AfterLoad::new(store);
    unknown_device(&racing).await;
    let revoked_at = at().plus(axess_clock::SignedDuration::minutes(5));
    racing.revoke_after_next_load(tenant(), device_id(), revoked_at);

    let svc = DeviceLifecycleService::new(racing.clone());
    let outcome = svc
        .promote_on_authn(
            &UserDevice::for_tests(
                tenant(),
                crate::authn::ids::testing::user("user-1"),
                ProvenDevice::for_tests(device_id()),
            ),
            at().plus(axess_clock::SignedDuration::minutes(6)),
        )
        .await
        .unwrap();

    assert_eq!(
        outcome,
        Some(DeviceTrustLevel::Revoked),
        "a promotion that lost to a revocation is reported as revoked, not as Seen"
    );
    let row = racing
        .inner
        .load(&tenant(), &device_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.trust_level, DeviceTrustLevel::Revoked);
    assert_eq!(
        row.revoked_at,
        Some(revoked_at),
        "the revocation timestamp must not be cleared"
    );
}

#[tokio::test]
async fn memory_promotion_never_undoes_a_revocation() {
    promotion_never_undoes_a_revocation(MemoryDeviceStore::new()).await;
}

#[cfg(any(feature = "sqlite", feature = "sqlite-unbundled"))]
#[tokio::test]
async fn sqlite_promotion_never_undoes_a_revocation() {
    promotion_never_undoes_a_revocation(
        crate::device::storage::sqlite::tests_support::store().await,
    )
    .await;
}

/// Binding a credential or recording its use must not write the trust
/// level, so a revocation made after the load survives and no binding is
/// added to the revoked device.
#[cfg(feature = "fido2")]
async fn webauthn_writes_never_undo_a_revocation<S: DeviceStore>(store: S) {
    use crate::device::types::AttestationClass;
    let racing = AfterLoad::new(store);
    unknown_device(&racing).await;
    let svc = DeviceLifecycleService::new(racing.clone());
    assert!(
        svc.bind_webauthn_credential(
            &owned(device_id()),
            "cred-1".into(),
            AttestationClass::None,
            at()
        )
        .await
        .unwrap()
    );

    // Revoked between the load and the write of a second binding.
    let revoked_at = at().plus(axess_clock::SignedDuration::minutes(5));
    racing.revoke_after_next_load(tenant(), device_id(), revoked_at);
    let added = svc
        .bind_webauthn_credential(
            &owned(device_id()),
            "cred-2".into(),
            AttestationClass::None,
            at(),
        )
        .await
        .unwrap();
    assert!(
        !added,
        "a binding must not be added to a device revoked meanwhile"
    );
    let row = racing
        .inner
        .load(&tenant(), &device_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.trust_level, DeviceTrustLevel::Revoked);
    assert_eq!(row.revoked_at, Some(revoked_at));
    assert_eq!(row.bindings.len(), 1, "only the first credential is bound");

    // The same window for a usage update.
    let fresh = tenant();
    let id2 = crate::authn::ids::testing::device("device-2");
    let mut d2 = row.clone();
    d2.id = id2;
    d2.trust_level = DeviceTrustLevel::Seen;
    d2.revoked_at = None;
    d2.fingerprint_hash = FingerprintHash::from_bytes([4u8; 32]);
    racing.save(&d2, crate::device::test_now()).await.unwrap();
    racing.revoke_after_next_load(fresh, id2, revoked_at);
    svc.record_webauthn_usage(
        &owned(id2),
        "cred-1",
        at().plus(axess_clock::SignedDuration::minutes(9)),
    )
    .await
    .unwrap();
    let row2 = racing.inner.load(&fresh, &id2).await.unwrap().unwrap();
    assert_eq!(row2.trust_level, DeviceTrustLevel::Revoked);
    assert_eq!(row2.revoked_at, Some(revoked_at));
}

#[cfg(feature = "fido2")]
#[tokio::test]
async fn memory_webauthn_writes_never_undo_a_revocation() {
    webauthn_writes_never_undo_a_revocation(MemoryDeviceStore::new()).await;
}

#[cfg(all(
    feature = "fido2",
    any(feature = "sqlite", feature = "sqlite-unbundled")
))]
#[tokio::test]
async fn sqlite_webauthn_writes_never_undo_a_revocation() {
    webauthn_writes_never_undo_a_revocation(
        crate::device::storage::sqlite::tests_support::store().await,
    )
    .await;
}

/// Two bindings edits that both read the row before either wrote it: the
/// second must notice, re-read, and keep the first one's binding too.
#[cfg(feature = "fido2")]
async fn concurrent_binding_edits_both_survive<S: DeviceStore>(store: S) {
    use crate::device::types::AttestationClass;
    let racing = AfterLoad::new(store);
    unknown_device(&racing).await;
    let other = DeviceBinding::Refresh {
        family_id: "fam-other".into(),
        issued_at: at(),
        last_used_at: at(),
    };
    racing.add_binding_after_next_load(tenant(), device_id(), other.clone());

    let svc = DeviceLifecycleService::new(racing.clone());
    let added = svc
        .bind_webauthn_credential(
            &owned(device_id()),
            "cred-1".into(),
            AttestationClass::None,
            at(),
        )
        .await
        .unwrap();

    assert!(added, "the binding is recorded after the retry");
    let row = racing
        .inner
        .load(&tenant(), &device_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.bindings.len(), 2, "neither edit was lost: {row:?}");
    assert!(row.bindings.contains(&other));
}

#[cfg(feature = "fido2")]
#[tokio::test]
async fn memory_concurrent_binding_edits_both_survive() {
    concurrent_binding_edits_both_survive(MemoryDeviceStore::new()).await;
}

#[cfg(all(
    feature = "fido2",
    any(feature = "sqlite", feature = "sqlite-unbundled")
))]
#[tokio::test]
async fn sqlite_concurrent_binding_edits_both_survive() {
    concurrent_binding_edits_both_survive(
        crate::device::storage::sqlite::tests_support::store().await,
    )
    .await;
}

/// Every write the lifecycle makes carries the `now` the caller gave it,
/// so a backend that expires rows by age never has to read the wall clock.
#[tokio::test]
async fn writes_carry_the_callers_now() {
    let store = AfterLoad::new(MemoryDeviceStore::new());
    let svc = DeviceLifecycleService::new(store.clone());
    let fp = FingerprintHash::from_bytes([9u8; 32]);
    let guest_time = at();
    let claim_time = at().plus(axess_clock::SignedDuration::minutes(7));
    let user = crate::authn::ids::testing::user("user-1");

    // A guest request creates the device: one `save` at the guest's time.
    svc.ensure_device(&tenant(), None, fp, guest_time, device_id_fn)
        .await
        .unwrap();
    // The first authenticated user claims it: one `claim_owner`.
    svc.ensure_device(&tenant(), Some(&user), fp, claim_time, device_id_fn)
        .await
        .unwrap();

    assert_eq!(
        *store.write_times.lock().unwrap(),
        vec![("create_or_find", guest_time), ("claim_owner", claim_time)]
    );
}

fn device_id_fn() -> DeviceId {
    device_id()
}

/// A hook that adds one binding to the test device and arms itself for the
/// next load, until it has made `edits` edits: a rival that writes between
/// every read and write of the caller.
#[cfg(feature = "fido2")]
fn edit_after_each_load(store: AfterLoad<MemoryDeviceStore>, edits: usize) -> Hook {
    Box::new(move || {
        Box::pin(async move {
            let row = store.inner.load(&tenant(), &device_id()).await.unwrap();
            let before = row.unwrap().bindings;
            let mut bindings = before.clone();
            bindings.push(DeviceBinding::Refresh {
                family_id: format!("fam-{edits}"),
                issued_at: at(),
                last_used_at: at(),
            });
            let done = store
                .inner
                .replace_bindings(&tenant(), &device_id(), &before, &bindings, at())
                .await
                .unwrap();
            assert_eq!(done, BindingsUpdate::Written);
            if edits > 1 {
                let next = edit_after_each_load(store.clone(), edits - 1);
                *store.hook.lock().unwrap() = Some(next);
            }
        })
    })
}

/// A binding whose every write loses to another editor is tried once and
/// then as often as the bound allows, and no more: the call ends, answers
/// that nothing was added, and has added nothing.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_binding_that_keeps_losing_is_given_up_at_the_bound() {
    use crate::device::types::AttestationClass;
    let racing = AfterLoad::new(MemoryDeviceStore::new());
    unknown_device(&racing).await;
    // More edits than the bound has tries, so only the bound ends the loop
    // with nothing added.
    let first = edit_after_each_load(racing.clone(), 3 * BINDINGS_RETRIES);
    *racing.hook.lock().unwrap() = Some(first);

    let added = DeviceLifecycleService::new(racing.clone())
        .bind_webauthn_credential(
            &owned(device_id()),
            "cred-1".into(),
            AttestationClass::None,
            at(),
        )
        .await
        .unwrap();

    assert!(!added, "the binding was given up");
    let writes = racing
        .write_times
        .lock()
        .unwrap()
        .iter()
        .filter(|(operation, _)| *operation == "replace_bindings")
        .count();
    assert_eq!(
        writes,
        BINDINGS_RETRIES + 1,
        "the first try and the retries"
    );
    let row = racing.inner.load(&tenant(), &device_id()).await.unwrap();
    assert!(
        !row.unwrap()
            .bindings
            .iter()
            .any(|binding| matches!(binding, DeviceBinding::WebAuthn { .. })),
        "no credential is bound"
    );
}

/// The use of a credential recorded while another editor changes the
/// device's bindings is written to the bindings as they are then: neither
/// the use nor the other edit is lost.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_credential_use_beside_a_bindings_edit_is_recorded() {
    use crate::device::types::AttestationClass;
    let racing = AfterLoad::new(MemoryDeviceStore::new());
    unknown_device(&racing).await;
    let svc = DeviceLifecycleService::new(racing.clone());
    assert!(
        svc.bind_webauthn_credential(
            &owned(device_id()),
            "cred-1".into(),
            AttestationClass::None,
            at(),
        )
        .await
        .unwrap()
    );
    let other = DeviceBinding::Refresh {
        family_id: "fam-other".into(),
        issued_at: at(),
        last_used_at: at(),
    };
    racing.add_binding_after_next_load(tenant(), device_id(), other.clone());

    let used_at = at().plus(axess_clock::SignedDuration::minutes(9));
    svc.record_webauthn_usage(&owned(device_id()), "cred-1", used_at)
        .await
        .unwrap();

    let row = racing
        .inner
        .load(&tenant(), &device_id())
        .await
        .unwrap()
        .unwrap();
    assert!(row.bindings.contains(&other), "the other edit stands");
    let recorded = row.bindings.iter().find_map(|binding| match binding {
        DeviceBinding::WebAuthn { last_used_at, .. } => Some(*last_used_at),
        _ => None,
    });
    assert_eq!(recorded, Some(used_at), "the use is recorded");
}
