//! A device resolver of an application's own, over
//! `DeviceLifecycleService::resolve_or_keep` as the device chapter describes
//! it, written against the facade alone.

#![cfg(all(feature = "device", feature = "testing"))]

use axess::authn::DeviceId;
use axess::backends::memory::{DeviceStore as MemoryDeviceStore, RefreshTokenStore};
use axess::device::{
    BoundDevice, DEFAULT_MAX_UNKNOWN_DEVICES_PER_USER, DeviceCookieConfig, DeviceLifecycleService,
    DeviceRequest, DeviceResolver, DeviceStore, DeviceToken, DeviceTrustLevel, FingerprintHash,
    MAX_DEVICE_COOKIE_ENTRIES, PresentedDevice, ResolveContext, ResolvedOrKept,
    cascade_revoke_devices_and_tokens, cookie_value,
};
use axess::testing::{MockClock, MockRng, tenant, user};
use axum::http::{HeaderValue, Request, header};

/// Resolves a device by its cookie, on a fingerprint of its own making.
struct OurResolver {
    lifecycle: DeviceLifecycleService<MemoryDeviceStore>,
    rng: MockRng,
}

impl DeviceResolver for OurResolver {
    type Error = <MemoryDeviceStore as DeviceStore>::Error;

    async fn resolve(&self, cx: &ResolveContext<'_>) -> Result<Option<BoundDevice>, Self::Error> {
        let Some(tenant) = cx.session_tenant() else {
            return Ok(None);
        };
        let presented = cx
            .headers()
            .get(header::COOKIE)
            .and_then(|value| value.to_str().ok()?.strip_prefix("device="))
            .map(PresentedDevice::parse_all)
            .unwrap_or_default();
        let (signed_in, session_device) = (cx.session_user(), cx.session_device());
        let request = DeviceRequest {
            tenant: &tenant,
            user: signed_in.as_ref(),
            fingerprint: Some(FingerprintHash::from_bytes([7; 32])),
            presented: &presented,
            session_device: session_device.as_ref(),
            keys: cx.keys(),
        };
        let resolved: Option<ResolvedOrKept> = self
            .lifecycle
            .resolve_or_keep(request, MockClock::reference_time(), &self.rng, || {
                DeviceId::new(&self.rng)
            })
            .await?;
        if let Some(resolved) = &resolved {
            let issued: Option<&DeviceToken> = resolved.issued();
            if let Some(token) = issued
                && let Ok(value) = HeaderValue::from_str(&cookie_value(&resolved.id(), token))
            {
                cx.set_device_cookie(value);
            }
        }
        Ok(resolved.map(|resolved| resolved.bound()))
    }
}

#[tokio::test]
async fn a_resolver_of_the_applications_own_finds_the_device_it_created() {
    let resolver = OurResolver {
        lifecycle: DeviceLifecycleService::new(MemoryDeviceStore::new()),
        rng: MockRng::new(1),
    };
    let head = |cookie: &str| {
        Request::builder()
            .header(header::COOKIE, cookie)
            .body(())
            .expect("a request")
            .into_parts()
            .0
    };

    let first = head("");
    let cx = ResolveContext::for_test(&first)
        .with_session_user(user("alice"))
        .with_session_tenant(tenant("acme"));
    let created = resolver.resolve(&cx).await.expect("the store answers");
    let Some(BoundDevice::Proven(created)) = created else {
        panic!("the first request is given a device: {created:?}");
    };
    let cookie = cx.issued_device_cookie().expect("its cookie");

    let second = head(&format!("device={}", cookie.to_str().expect("text")));
    let cx = ResolveContext::for_test(&second)
        .with_session_user(user("alice"))
        .with_session_tenant(tenant("acme"));
    let found = resolver.resolve(&cx).await.expect("the store answers");
    assert_eq!(found.map(|device| device.id()), Some(created.id()));
    assert!(cx.issued_device_cookie().is_none(), "no second cookie");

    // What a compromise hook of the application's own calls, as the refresh
    // chapter tells it to.
    let devices = resolver.lifecycle.store();
    let compromised = [(tenant("acme"), created.id())];
    let revoked = cascade_revoke_devices_and_tokens(
        devices,
        &RefreshTokenStore::new(),
        &compromised,
        MockClock::reference_time(),
    )
    .await;
    assert_eq!(revoked, 1);
    let row = devices.load(&tenant("acme"), &created.id()).await;
    let level = row.expect("the store answers").map(|row| row.trust_level);
    assert_eq!(level, Some(DeviceTrustLevel::Revoked));
}

#[test]
fn the_bounds_the_device_chapter_names_are_named_by_the_facade() {
    assert_eq!(DEFAULT_MAX_UNKNOWN_DEVICES_PER_USER, 32);
    assert_eq!(MAX_DEVICE_COOKIE_ENTRIES, 8);
    assert_eq!(DeviceCookieConfig::default().name(), "__Host-axess_device");
}
