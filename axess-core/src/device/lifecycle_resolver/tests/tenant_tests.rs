//! The tenant a device is scoped to: a request that carries a user and
//! yields no tenant is reported, and a guest's is not; a lookup that answers
//! a signed-in session another tenant than the session's resolves no device,
//! and is reported unless the session is an impersonation. Without a tenant
//! no device is created and no cookie is issued, which must not pass
//! unnoticed.

use super::*;

/// A request of a session signed in to `tenant` as `user`.
fn signed_in(user: &str, tenant: TenantId) -> Req {
    let mut req = req_with(Some("Mozilla/5.0"), Some(tenant), None);
    req.user = Some(crate::authn::ids::testing::user(user));
    req
}

fn resolver_with(
    tenant: TenantSource,
) -> LifecycleDeviceResolver<DefaultFingerprintExtractor, MemoryDeviceStore, MockClock> {
    LifecycleDeviceResolver::new(
        DefaultFingerprintExtractor::new(fixed_pepper()),
        DeviceLifecycleService::new(MemoryDeviceStore::new()),
        MockClock::at(Timestamp::from_utc(2026, 1, 1, 0, 0, 0).unwrap()),
        tenant,
    )
}

/// The session source cannot produce the fault: the session layer hands the
/// resolver the tenant the session authenticated into beside its user, so an
/// authenticated request gets a device and its cookie.
#[tokio::test]
async fn the_session_source_reads_the_sessions_tenant_and_mints_a_device() {
    let resolver = resolver_with(TenantSource::Session);
    let parts = signed_in("u1", crate::authn::ids::testing::tenant("t1"));
    let resolved = resolver.resolve(&parts.cx()).await.unwrap();
    assert!(resolved.is_some(), "a device is created for the user");
    assert!(issued_cookie(&parts).is_some(), "and its cookie is issued");
    assert!(!resolver.reported_missing_tenant());
    let owned = resolver
        .lifecycle
        .store()
        .find_for_user(
            &crate::authn::ids::testing::tenant("t1"),
            &crate::authn::ids::testing::user("u1"),
            10,
        )
        .await
        .unwrap();
    assert_eq!(owned.len(), 1, "in the session's tenant");
}

/// A tenant function that answers nothing for an authenticated request
/// mints nothing, and says so: the resolution fails, so the session keeps
/// the device it has, and the report is made on the first such request.
#[tokio::test]
async fn a_user_without_a_tenant_is_reported_and_mints_nothing() {
    let resolver = make_resolver().with_tenant_fn(|_| None);
    assert!(!resolver.reported_missing_tenant());
    let parts = req_with(Some("Mozilla/5.0"), None, None);
    assert!(matches!(
        resolver.resolve(&parts.cx()).await,
        Err(LifecycleResolveError::TenantMissing)
    ));
    assert!(
        issued_cookie(&parts).is_none(),
        "no cookie without a tenant"
    );
    assert!(
        resolver.reported_missing_tenant(),
        "the first authenticated request with no tenant is reported"
    );
    // A clone shares the report, so it is made once per resolver.
    assert!(resolver.clone().reported_missing_tenant());
}

/// A guest has no tenant under the session source, and that is not a
/// fault.
#[tokio::test]
async fn a_guest_without_a_tenant_is_not_reported() {
    let resolver = make_resolver().with_user_fn(|_| None);
    let parts = req_with(Some("Mozilla/5.0"), None, None);
    assert_eq!(resolver.resolve(&parts.cx()).await.unwrap(), None);
    assert!(!resolver.reported_missing_tenant());
}

/// A lookup reads the request, which the client writes. For a signed-in
/// session its answer is held to the tenant the session runs in: an
/// answer naming another tenant resolves no device, writes nothing and
/// issues no cookie, and the first one is reported for the resolver and its
/// clones. The same holds for a function given with `with_tenant_fn`.
#[tokio::test]
async fn a_lookup_answering_another_tenant_than_the_sessions_resolves_no_device() {
    let session = crate::authn::ids::testing::tenant("t1");
    let lookups = [
        resolver_with(TenantSource::from_fn(|_| {
            Box::pin(async { Some(crate::authn::ids::testing::tenant("other")) })
        })),
        resolver_with(TenantSource::Session)
            .with_tenant_fn(|_| Some(crate::authn::ids::testing::tenant("other"))),
    ];
    for resolver in lookups {
        assert!(!resolver.reported_other_tenant());
        for _ in 0..3 {
            let parts = signed_in("u1", session);
            assert_eq!(resolver.resolve(&parts.cx()).await.unwrap(), None);
            assert!(issued_cookie(&parts).is_none(), "no cookie");
        }
        assert!(resolver.lifecycle.store().is_empty(), "nothing is written");
        assert!(resolver.reported_other_tenant());
        assert!(resolver.clone().reported_other_tenant());
        assert!(!resolver.reported_missing_tenant());
    }
}

/// An impersonated session whose lookup answers another tenant, as a
/// lookup of the request answers the administrator's under an impersonation
/// across tenants, resolves no device and is not reported, so the report
/// stays for the first session that is not impersonated.
#[tokio::test]
async fn an_impersonated_sessions_other_tenant_resolves_no_device_and_is_not_reported() {
    let session = crate::authn::ids::testing::tenant("t1");
    let resolver = resolver_with(TenantSource::from_fn(|_| {
        Box::pin(async { Some(crate::authn::ids::testing::tenant("other")) })
    }));
    let impersonation = signed_in("admin", session);
    let mut cx = impersonation.cx();
    cx.impersonated = true;
    assert_eq!(resolver.resolve(&cx).await.unwrap(), None);
    drop(cx);
    assert!(issued_cookie(&impersonation).is_none(), "no cookie");
    assert!(!resolver.reported_other_tenant());

    let ordinary = signed_in("u1", session);
    assert_eq!(resolver.resolve(&ordinary.cx()).await.unwrap(), None);
    assert!(resolver.reported_other_tenant());
    assert!(resolver.lifecycle.store().is_empty(), "nothing is written");
}

/// A lookup that answers the session's tenant, and one that answers a
/// guest's tenant, which no session names, are taken.
#[tokio::test]
async fn a_lookup_answering_the_sessions_tenant_or_a_guests_is_taken() {
    let tenant = crate::authn::ids::testing::tenant("t1");
    let resolver = resolver_with(TenantSource::from_fn(move |_| {
        Box::pin(async move { Some(tenant) })
    }));
    let first = signed_in("u1", tenant);
    let id = resolver
        .resolve(&first.cx())
        .await
        .unwrap()
        .expect("a device in the session's tenant")
        .id();
    let cookie = issued_cookie(&first).expect("its cookie is issued");

    // A guest of the same browser, with no session tenant: the lookup's
    // tenant is the one its device is found in.
    let mut guest = req_with(Some("Mozilla/5.0"), None, None);
    guest
        .head
        .headers
        .insert(axum::http::header::COOKIE, cookie_header(&cookie));
    assert_eq!(
        resolver.resolve(&guest.cx()).await.unwrap().map(|d| d.id()),
        Some(id)
    );
    assert!(!resolver.reported_other_tenant());
}
