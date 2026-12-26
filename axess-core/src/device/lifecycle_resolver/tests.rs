//! `tests`: the unit tests of `lifecycle_resolver.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;
use crate::device::fingerprint::DefaultFingerprintExtractor;
use crate::device::proof::DeviceCookieSlot;
use crate::device::store::MemoryDeviceStore;
use crate::device::types::DeviceTrustLevel;
use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axum::body::Body;
use axum::http::Request;
use axum::http::request::Parts;
use std::net::Ipv4Addr;

fn fixed_pepper() -> super::super::fingerprint::TenantPepperResolver {
    Arc::new(|t: &TenantId| {
        t.as_uuid();
        [42u8; 32]
    })
}

fn make_resolver()
-> LifecycleDeviceResolver<DefaultFingerprintExtractor, MemoryDeviceStore, MockClock> {
    let store = MemoryDeviceStore::new();
    let lifecycle = DeviceLifecycleService::new(store);
    let clock = MockClock::at(Timestamp::from_utc(2026, 1, 1, 0, 0, 0).unwrap());
    let extractor = DefaultFingerprintExtractor::new(fixed_pepper());
    // An authenticated user on every request unless a test says otherwise:
    // devices are created for users.
    LifecycleDeviceResolver::new(extractor, lifecycle, clock, TenantSource::Session)
        .with_user_fn(|_| Some(crate::authn::ids::testing::user("u1")))
}

/// A request's head and what the session layer hands the resolver beside
/// it: the person at the session's browser, the session's tenant, the device
/// the session was bound to and the address the edge resolved. A context of
/// it leaves its cookie in the slot here when it is dropped, so a test reads
/// the cookie the resolver left after the call.
struct Req {
    head: Parts,
    user: Option<UserId>,
    tenant: Option<TenantId>,
    device: Option<DeviceId>,
    address: Option<IpAddr>,
    slot: DeviceCookieSlot,
}

/// The context of a [`Req`], which hands the request its cookie on drop.
struct ReqContext<'a> {
    cx: ResolveContext<'a>,
    slot: &'a DeviceCookieSlot,
}

impl<'a> std::ops::Deref for ReqContext<'a> {
    type Target = ResolveContext<'a>;

    fn deref(&self) -> &Self::Target {
        &self.cx
    }
}

impl std::ops::DerefMut for ReqContext<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.cx
    }
}

impl Drop for ReqContext<'_> {
    fn drop(&mut self) {
        if let Some(value) = self.cx.take_device_cookie() {
            self.slot.set(value);
        }
    }
}

impl Req {
    /// The context the resolver reads for this request.
    fn cx(&self) -> ReqContext<'_> {
        let mut cx = ResolveContext::for_test(&self.head);
        if let Some(user) = self.user {
            cx = cx.with_session_user(user);
        }
        if let Some(tenant) = self.tenant {
            cx = cx.with_session_tenant(tenant);
        }
        if let Some(device) = self.device {
            cx = cx.with_session_device(device);
        }
        if let Some(address) = self.address {
            cx = cx.with_address(address);
        }
        ReqContext {
            cx,
            slot: &self.slot,
        }
    }
}

/// A request with `ua` as its `User-Agent`, `tenant` as its session's
/// tenant, and `forwarded`, when given, in an `X-Forwarded-For` header: an
/// address the client wrote and the edge did not resolve.
fn req_with(ua: Option<&str>, tenant: Option<TenantId>, forwarded: Option<IpAddr>) -> Req {
    let mut req: Request<Body> = Request::new(Body::empty());
    if let Some(v) = ua {
        req.headers_mut().insert(
            axum::http::header::USER_AGENT,
            axum::http::HeaderValue::from_str(v).unwrap(),
        );
    }
    if let Some(ip) = forwarded {
        req.headers_mut().insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_str(&ip.to_string()).unwrap(),
        );
    }
    Req {
        head: req.into_parts().0,
        user: None,
        tenant,
        device: None,
        address: None,
        slot: DeviceCookieSlot::default(),
    }
}

/// A client-IP hook of a deployment that trusts the `X-Forwarded-For` its
/// own proxy writes.
fn ip_from_forwarded_header(cx: &ResolveContext<'_>) -> Option<IpAddr> {
    cx.headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
}

/// Pin: no tenant in the request creates no device, as devices are
/// tenant-scoped by design. For a request that carries a user that is a
/// failed resolution, so the session keeps the device it has; for a guest
/// it is no device.
#[tokio::test]
async fn a_missing_tenant_creates_no_device() {
    let parts = req_with(Some("Mozilla/5.0"), None, None);
    assert!(matches!(
        make_resolver().resolve(&parts.cx()).await,
        Err(LifecycleResolveError::TenantMissing)
    ));
    let for_a_guest = make_resolver().with_user_fn(|_| None);
    assert_eq!(for_a_guest.resolve(&parts.cx()).await.unwrap(), None);
}

/// Pin: a request the extractor cannot fingerprint (no User-Agent) is found
/// by what it presents, and no device is created for it. A request that
/// carries a user and neither proves a device nor keeps its session's has no
/// device, and the first one is reported; a guest's has no device whatever
/// it presents, and is silent.
#[tokio::test]
async fn a_missing_user_agent_creates_no_device() {
    let resolver = make_resolver();
    let tenant = crate::authn::ids::testing::tenant("t1");
    let parts = req_with(None, Some(tenant), None);
    assert!(!resolver.reported_missing_fingerprint());
    assert_eq!(resolver.resolve(&parts.cx()).await.unwrap(), None);
    assert!(
        issued_cookie(&parts).is_none(),
        "no cookie without a fingerprint"
    );
    assert!(resolver.lifecycle.store().is_empty(), "nothing is written");
    assert!(
        resolver.reported_missing_fingerprint(),
        "the first authenticated request given no device is reported"
    );
    // A clone shares the report, so it is made once per resolver.
    assert!(resolver.clone().reported_missing_fingerprint());
    assert!(!resolver.reported_missing_tenant());

    // A device a request with a User-Agent created, and its cookie.
    let with_agent = req_with(Some("Mozilla/5.0"), Some(tenant), None);
    let id = resolver
        .resolve(&with_agent.cx())
        .await
        .unwrap()
        .expect("created")
        .id();
    let cookie = issued_cookie(&with_agent).expect("a cookie was issued");

    // Without a User-Agent the cookie's token proves the device.
    let mut presenting = req_with(None, Some(tenant), None);
    presenting
        .head
        .headers
        .insert(axum::http::header::COOKIE, cookie_header(&cookie));
    let found = resolver.resolve(&presenting.cx()).await.unwrap();
    assert!(
        matches!(found, Some(BoundDevice::Proven(proof)) if proof.id() == id),
        "the token proves the device: {found:?}"
    );
    // Without a token the session's device is kept, unproven.
    let mut kept = req_with(None, Some(tenant), None);
    kept.device = Some(id);
    assert_eq!(
        resolver.resolve(&kept.cx()).await.unwrap(),
        Some(BoundDevice::Unproven(id))
    );
    assert_eq!(resolver.lifecycle.store().len(), 1, "no device is created");

    // A guest's request without a User-Agent has no device, its token
    // notwithstanding, and is not reported.
    let guest_on_the_store = resolver.clone().with_user_fn(|_| None);
    assert_eq!(
        guest_on_the_store.resolve(&presenting.cx()).await.unwrap(),
        None
    );
    let for_a_guest = make_resolver().with_user_fn(|_| None);
    assert_eq!(for_a_guest.resolve(&parts.cx()).await.unwrap(), None);
    assert!(!for_a_guest.reported_missing_fingerprint());
}

/// Pin: full happy path. UA + tenant + IP + a user → resolver creates a
/// device at Unknown and returns its id; presenting the cookie it issued
/// returns the same id, and the same request without the cookie does not.
#[tokio::test]
async fn happy_path_creates_then_a_cookie_finds() {
    let resolver = make_resolver();
    let tenant = crate::authn::ids::testing::tenant("t1");
    let ip = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));

    let parts1 = req_with(Some("Mozilla/5.0"), Some(tenant), ip);
    let id1 = resolver
        .resolve(&parts1.cx())
        .await
        .unwrap()
        .expect("created")
        .id();
    let cookie = issued_cookie(&parts1).expect("a cookie was issued");

    let mut parts2 = req_with(Some("Mozilla/5.0"), Some(tenant), ip);
    parts2
        .head
        .headers
        .insert(axum::http::header::COOKIE, cookie_header(&cookie));
    let id2 = resolver
        .resolve(&parts2.cx())
        .await
        .unwrap()
        .expect("found")
        .id();
    assert_eq!(id1, id2, "the cookie names the device");
    assert!(issued_cookie(&parts2).is_none(), "nothing new is issued");

    // Same headers, no cookie: not the same device.
    let parts3 = req_with(Some("Mozilla/5.0"), Some(tenant), ip);
    let id3 = resolver
        .resolve(&parts3.cx())
        .await
        .unwrap()
        .expect("created")
        .id();
    assert_ne!(id1, id3, "matching headers alone must not find a device");

    // Confirm trust level is Unknown.
    let device = resolver
        .lifecycle
        .store()
        .load(&tenant, &id1)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(device.trust_level, DeviceTrustLevel::Unknown);
}

/// The `Set-Cookie` value the resolver left for the request, if any.
fn issued_cookie(req: &Req) -> Option<String> {
    req.slot
        .take_shared()
        .map(|v| v.to_str().unwrap().to_string())
}

/// The `Cookie` header a browser would send back for a `Set-Cookie` value.
fn cookie_header(set_cookie: &str) -> axum::http::HeaderValue {
    axum::http::HeaderValue::from_str(set_cookie.split(';').next().unwrap()).unwrap()
}

/// Pin: `new_id_fn` override. Swap in a deterministic id generator
/// (the DST use case) and confirm the resolver uses it on the
/// create path.
#[tokio::test]
async fn new_id_fn_override_is_honoured() {
    let resolver =
        make_resolver().with_new_id_fn(|| crate::authn::ids::testing::device("dev-fixed"));
    let tenant = crate::authn::ids::testing::tenant("t1");
    let parts = req_with(Some("Mozilla/5.0"), Some(tenant), None);
    let id = resolver
        .resolve(&parts.cx())
        .await
        .unwrap()
        .expect("created")
        .id();
    assert_eq!(id, crate::authn::ids::testing::device("dev-fixed"));
}

/// Pin: `with_tenant_fn`. Read the tenant of a request with no session
/// tenant from a custom location (here: a header). Confirms the hook
/// actually changes the lookup path.
#[tokio::test]
async fn tenant_fn_override_is_honoured() {
    let resolver = make_resolver().with_tenant_fn(|cx: &ResolveContext<'_>| {
        cx.headers()
            .get("x-tenant")
            .and_then(|v| v.to_str().ok())
            .map(crate::authn::ids::testing::tenant)
    });
    let mut req: Request<Body> = Request::new(Body::empty());
    req.headers_mut().insert(
        axum::http::header::USER_AGENT,
        axum::http::HeaderValue::from_static("UA"),
    );
    req.headers_mut().insert(
        "x-tenant",
        axum::http::HeaderValue::from_static("from-header"),
    );
    let parts = req.into_parts().0;
    let id = resolver
        .resolve(&ResolveContext::for_test(&parts))
        .await
        .unwrap()
        .expect("created from header tenant")
        .id();
    let device = resolver
        .lifecycle
        .store()
        .load(&crate::authn::ids::testing::tenant("from-header"), &id)
        .await
        .unwrap()
        .expect("device persisted under header-derived tenant");
    assert_eq!(
        device.tenant_id,
        crate::authn::ids::testing::tenant("from-header"),
        "override must drive which tenant scope receives the device"
    );
}

/// Pin: `user_fn` override. When set, the created Device row
/// carries the resolved UserId.
#[tokio::test]
async fn user_fn_override_populates_device_user_id() {
    let resolver = make_resolver().with_user_fn(|cx: &ResolveContext<'_>| {
        cx.uri().host();
        Some(crate::authn::ids::testing::user("u-from-extension"))
    });
    let tenant = crate::authn::ids::testing::tenant("t1");
    let parts = req_with(Some("Mozilla/5.0"), Some(tenant), None);
    let id = resolver
        .resolve(&parts.cx())
        .await
        .unwrap()
        .expect("created")
        .id();
    let device = resolver
        .lifecycle
        .store()
        .load(&tenant, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        device.user_id,
        Some(crate::authn::ids::testing::user("u-from-extension")),
        "user_fn must populate device.user_id at creation time"
    );
}

/// Pin: a custom `client_ip_fn` (a deployment that reads the address its
/// own proxy writes) feeds the fingerprint. Two requests with the same UA
/// but different /24s are stored with different fingerprints.
#[tokio::test]
async fn custom_client_ip_fn_distinguishes_subnets() {
    let resolver = make_resolver().with_client_ip_fn(ip_from_forwarded_header);
    let tenant = crate::authn::ids::testing::tenant("t1");
    let p1 = req_with(
        Some("Mozilla/5.0"),
        Some(tenant),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
    );
    let p2 = req_with(
        Some("Mozilla/5.0"),
        Some(tenant),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1))),
    );
    let fingerprint_of = |id| {
        let lifecycle = resolver.lifecycle.clone();
        async move {
            lifecycle
                .store()
                .load(&tenant, &id)
                .await
                .unwrap()
                .unwrap()
                .fingerprint_hash
        }
    };
    let id_a = resolver.resolve(&p1.cx()).await.unwrap().expect("a").id();
    let id_b = resolver.resolve(&p2.cx()).await.unwrap().expect("b").id();
    assert_ne!(
        fingerprint_of(id_a).await,
        fingerprint_of(id_b).await,
        "different /24s on the same UA must yield different fingerprints"
    );
}

/// Pin: the default `client_ip_fn` reads only the address the edge
/// resolved, so an address the request names in a header does not
/// influence the fingerprint without an explicit override. Two requests on
/// the same UA are stored with the same fingerprint regardless of it.
#[tokio::test]
async fn the_default_hook_ignores_an_address_the_edge_did_not_resolve() {
    let resolver = make_resolver();
    let tenant = crate::authn::ids::testing::tenant("t1");
    let p1 = req_with(
        Some("Mozilla/5.0"),
        Some(tenant),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
    );
    let p2 = req_with(
        Some("Mozilla/5.0"),
        Some(tenant),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1))),
    );
    let id_a = resolver.resolve(&p1.cx()).await.unwrap().expect("a").id();
    let id_b = resolver.resolve(&p2.cx()).await.unwrap().expect("b").id();
    let store = resolver.lifecycle.store();
    let fp_a = store
        .load(&tenant, &id_a)
        .await
        .unwrap()
        .unwrap()
        .fingerprint_hash;
    let fp_b = store
        .load(&tenant, &id_b)
        .await
        .unwrap()
        .unwrap()
        .fingerprint_hash;
    assert_eq!(
        fp_a, fp_b,
        "the default hook reads no address but the edge's"
    );
}

/// Pin: clock injection. The create path uses `clock.now()` for
/// `first_seen_at` / `last_seen_at`. Confirms DST drives time.
#[tokio::test]
async fn create_uses_injected_clock_for_timestamps() {
    let store = MemoryDeviceStore::new();
    let lifecycle = DeviceLifecycleService::new(store);
    let frozen = Timestamp::from_utc(2026, 6, 1, 12, 0, 0).unwrap();
    let clock = MockClock::at(frozen);
    let extractor = DefaultFingerprintExtractor::new(fixed_pepper());
    let resolver = LifecycleDeviceResolver::new(extractor, lifecycle, clock, TenantSource::Session)
        .with_user_fn(|_| Some(crate::authn::ids::testing::user("u1")));

    let tenant = crate::authn::ids::testing::tenant("t1");
    let parts = req_with(Some("Mozilla/5.0"), Some(tenant), None);
    let id = resolver
        .resolve(&parts.cx())
        .await
        .unwrap()
        .expect("created")
        .id();
    let device = resolver
        .lifecycle
        .store()
        .load(&tenant, &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(device.first_seen_at, frozen);
    assert_eq!(device.last_seen_at, frozen);
}

/// The default new-device id is a UUID drawn from the resolver's RNG: with a
/// seeded RNG the first device gets the first draw and a second device (a
/// different browser) the second.
#[tokio::test]
async fn default_device_ids_are_the_injected_rngs_draws() {
    use axess_rng::testing::MockRng;
    let resolver = make_resolver().with_rng(MockRng::new(41));
    let tenant = crate::authn::ids::testing::tenant("t1");

    let first = resolver
        .resolve(&req_with(Some("Browser/1"), Some(tenant), None).cx())
        .await
        .unwrap()
        .expect("created")
        .id();
    let second = resolver
        .resolve(&req_with(Some("Browser/2"), Some(tenant), None).cx())
        .await
        .unwrap()
        .expect("created")
        .id();

    let rng = MockRng::new(41);
    let expect = |rng: &MockRng| {
        // A new device draws its token first, then its id.
        drop(crate::device::proof::DeviceToken::mint(rng));
        DeviceId::try_new(axess_identity::mint_v4(rng).to_string()).expect("uuid is a device id")
    };
    assert_eq!(first, expect(&rng));
    assert_eq!(second, expect(&rng));
    assert_ne!(first, second);
}

/// The default hook reads the address the edge resolved, so two requests
/// on one User-Agent from different networks are fingerprinted apart.
#[tokio::test]
async fn the_default_hook_reads_the_address_the_edge_resolved() {
    let resolver = make_resolver();
    let tenant = crate::authn::ids::testing::tenant("t1");
    let served_from = |ip: [u8; 4]| {
        let mut parts = req_with(Some("Mozilla/5.0"), Some(tenant), None);
        parts.address = Some(IpAddr::V4(Ipv4Addr::from(ip)));
        parts
    };
    let id_a = resolver
        .resolve(&served_from([198, 51, 100, 7]).cx())
        .await
        .unwrap()
        .expect("a")
        .id();
    let id_b = resolver
        .resolve(&served_from([203, 0, 113, 9]).cx())
        .await
        .unwrap()
        .expect("b")
        .id();
    let store = resolver.lifecycle.store();
    let fp_a = store
        .load(&tenant, &id_a)
        .await
        .unwrap()
        .unwrap()
        .fingerprint_hash;
    let fp_b = store
        .load(&tenant, &id_b)
        .await
        .unwrap()
        .unwrap()
        .fingerprint_hash;
    assert_ne!(
        fp_a, fp_b,
        "the address the edge resolved is part of the default fingerprint"
    );
}

mod proof_tests;
mod shared_profile_tests;
mod tenant_tests;

/// A signed-in request with no tenant, and one that can be given no device
/// for want of a fingerprint, are each logged on the first such request and
/// on none after it: the first is what tells the operator, and a line for
/// every request would bury it.
#[tokio::test]
async fn a_missing_tenant_and_a_missing_fingerprint_are_each_logged_once() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let logged = |level: tracing::Level, text: &str| {
        capture
            .events()
            .iter()
            .filter(|e| e.level == level && e.message.contains(text))
            .count()
    };
    let no_tenant = make_resolver().with_tenant_fn(|_| None);
    let no_fingerprint = make_resolver();
    let tenant = crate::authn::ids::testing::tenant("t1");
    for request in 1..=3 {
        let parts = req_with(Some("Mozilla/5.0"), None, None);
        assert!(no_tenant.resolve(&parts.cx()).await.is_err());
        let parts = req_with(None, Some(tenant), None);
        assert_eq!(no_fingerprint.resolve(&parts.cx()).await.unwrap(), None);
        assert_eq!(
            logged(tracing::Level::ERROR, "found a user and no tenant"),
            1,
            "after request {request}"
        );
        assert_eq!(
            logged(tracing::Level::WARN, "could not fingerprint the request"),
            1,
            "after request {request}"
        );
    }
}

/// What a browser would drop is refused where the resolver is built: a
/// lifetime that reads as `Max-Age=0`, a name that is no cookie name, and a
/// prefix that asks for the `Secure` attribute the development form lacks.
#[test]
fn a_device_cookie_a_browser_drops_is_refused_when_the_resolver_is_built() {
    let strict = DeviceCookieConfig::default;
    let local = DeviceCookieConfig::insecure_for_local_development;
    let build = |cookie: DeviceCookieConfig| {
        let resolver = LifecycleDeviceResolver::new(
            DefaultFingerprintExtractor::new(fixed_pepper()),
            DeviceLifecycleService::new(MemoryDeviceStore::new()),
            MockClock::at_reference(),
            TenantSource::Session,
        );
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(resolver.with_cookie(cookie));
        }))
    };
    for taken in [
        strict(),
        strict().with_max_age(std::time::Duration::from_secs(1)),
        strict().with_name("acme_device"),
        strict().with_name("__Secure-acme.device"),
        local(),
        local().with_name("acme-device"),
    ] {
        assert!(build(taken.clone()).is_ok(), "{taken:?}");
    }
    for (refused, why) in [
        (strict().with_max_age(std::time::Duration::ZERO), "max_age"),
        (
            strict().with_max_age(std::time::Duration::from_millis(999)),
            "max_age",
        ),
        (strict().with_name(""), "name"),
        (strict().with_name("acme device"), "name"),
        (strict().with_name("acme;device"), "name"),
        (local().with_name("__Host-axess_device"), "`Secure`"),
        (local().with_name("__host-axess_device"), "`Secure`"),
        (local().with_name("__Secure-axess_device"), "`Secure`"),
    ] {
        let panic = build(refused.clone()).expect_err("a cookie no browser keeps");
        let said = panic.downcast_ref::<String>().expect("a message");
        assert!(said.contains(why), "{refused:?}: {said}");
    }
}
