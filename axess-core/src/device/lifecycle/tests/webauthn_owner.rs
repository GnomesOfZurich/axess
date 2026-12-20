//! A WebAuthn call that writes nothing claims nothing: a device with no
//! owner stays without one when the binding asked for is already there, or
//! the credential used is not bound to it.

use super::*;
use crate::device::store::MemoryDeviceStore;
use crate::device::types::{AttestationClass, DeviceBinding};

/// A device with no owner that carries the WebAuthn credential `cred-held`.
async fn unowned_with_credential() -> (DeviceLifecycleService<MemoryDeviceStore>, UserDevice) {
    let svc = DeviceLifecycleService::new(MemoryDeviceStore::new());
    let (t, u, id) = ids();
    svc.ensure_device(&t, None, fingerprint(21), now_at(9, 0), || id)
        .await
        .unwrap();
    let binding = DeviceBinding::WebAuthn {
        credential_id: "cred-held".into(),
        attestation_class: AttestationClass::Basic,
        bound_at: now_at(9, 0),
        last_used_at: now_at(9, 0),
    };
    let written = svc
        .store()
        .replace_bindings(&t, &id, &[], &[binding], now_at(9, 0))
        .await
        .unwrap();
    assert_eq!(written, BindingsUpdate::Written);
    let row = svc.store().load(&t, &id).await.unwrap().unwrap();
    assert_eq!(row.user_id, None, "the device starts with no owner");
    (svc, of_user(t, u, id))
}

#[tokio::test]
async fn a_use_of_a_credential_the_device_does_not_carry_claims_nothing() {
    let (svc, device) = unowned_with_credential().await;

    svc.record_webauthn_usage(&device, "cred-other", now_at(10, 0))
        .await
        .unwrap();

    let row = svc
        .store()
        .load(&device.tenant(), &device.device().id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.user_id, None,
        "no binding matched, so nothing was written"
    );
}

#[tokio::test]
async fn a_binding_already_there_claims_nothing() {
    let (svc, device) = unowned_with_credential().await;

    let added = svc
        .bind_webauthn_credential(
            &device,
            "cred-held".into(),
            AttestationClass::Basic,
            now_at(10, 0),
        )
        .await
        .unwrap();

    assert!(!added, "the credential was already bound");
    let row = svc
        .store()
        .load(&device.tenant(), &device.device().id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.user_id, None,
        "nothing was added, so nothing was written"
    );
}
