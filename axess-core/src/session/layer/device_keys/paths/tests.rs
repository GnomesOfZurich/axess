//! The identifier header, which names a device to the refresh path and to a
//! request proof and is the one value there that any caller chooses; and
//! the registration window as the registration path and the offer read it.

use super::*;
use crate::session::layer::entries::RowFate;
use axess_clock::testing::Shift;
use proptest::prelude::*;

fn headers(value: &str) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(draft::SESSION_ID_HEADER),
        HeaderValue::from_str(value).ok()?,
    );
    Some(headers)
}

/// The identifier the layer hands out reads back as the tenant and the
/// device it was made for, bare as the draft's algorithm appends it and
/// quoted as the draft defines the header, with parameters ignored; nothing
/// shorter, longer or otherwise shaped names a device.
#[test]
fn the_identifier_names_one_tenant_and_one_device() {
    let tenant = crate::authn::ids::testing::tenant("t");
    let device = crate::authn::ids::testing::device("d");
    let written = identifier(&tenant, &device);
    for value in [
        written.clone(),
        format!("\"{written}\""),
        format!("\"{written}\";v=1"),
        format!(" {written}"),
    ] {
        assert_eq!(
            named_device(&headers(&value).unwrap()),
            Some((tenant, device)),
            "{value:?}"
        );
    }
    assert_eq!(named_device(&HeaderMap::new()), None);
    let tenant_only = tenant.to_string();
    let doubled = format!("{written}.{device}");
    let unclosed = format!("\"{written}");
    for value in [
        "",
        ".",
        "a.b",
        "\"\"",
        tenant_only.as_str(),
        doubled.as_str(),
        unclosed.as_str(),
        "not-an-identifier",
    ] {
        assert_eq!(named_device(&headers(value).unwrap()), None, "{value:?}");
    }
}

/// The browser's proof is read from its header quoted or bare, and the
/// app's from its own header as it stands.
#[test]
fn a_presented_proof_is_read_quoted_or_bare() {
    let with = |name: &'static str, value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_str(value).unwrap(),
        );
        headers
    };
    for value in ["a.b.c", "\"a.b.c\"", "\"a.b.c\";x=1"] {
        assert_eq!(
            presented_proof(&with(draft::RESPONSE_HEADER, value)),
            Some(("a.b.c", KeyProofShape::Browser)),
            "{value:?}"
        );
    }
    assert_eq!(
        presented_proof(&with(draft::RESPONSE_HEADER, "\"a.b.c")),
        None
    );
    assert_eq!(
        presented_proof(&with(APP_PROOF_HEADER, "a.b.c")),
        Some(("a.b.c", KeyProofShape::App))
    );
    assert_eq!(presented_proof(&HeaderMap::new()), None);
}

/// An answer of a key path may not be embedded or read by another origin.
#[test]
fn a_key_path_answer_is_for_its_client_alone() {
    let response = for_its_client_alone(refused());
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.headers()["cross-origin-resource-policy"],
        "same-origin"
    );
    assert_eq!(response.headers()[header::X_FRAME_OPTIONS], "DENY");
}

proptest! {
    /// Arbitrary text in the header never panics, and names no device
    /// unless it holds the dot that joins the two ids.
    #[test]
    fn arbitrary_text_without_a_dot_names_no_device(value in "[^.]{0,96}") {
        if let Some(headers) = headers(&value) {
            prop_assert_eq!(named_device(&headers), None);
        }
    }

    /// Arbitrary text never panics the reader.
    #[test]
    fn arbitrary_text_never_panics(value in "\\PC{0,96}") {
        if let Some(headers) = headers(&value) {
            let named = named_device(&headers);
            prop_assert!(named.is_none() || value.contains('.'));
        }
    }
}

// ── The registration window ──────────────────────────────────────────────

/// The default registration window, in seconds.
const WINDOW: i64 = 120;

fn at(secs: i64) -> Timestamp {
    axess_clock::testing::MockClock::reference_time()
        .plus(axess_clock::SignedDuration::seconds(secs))
}

fn user() -> UserId {
    crate::authn::ids::testing::user("u")
}

fn tenant() -> TenantId {
    crate::authn::ids::testing::tenant("t")
}

fn device() -> DeviceId {
    crate::authn::ids::testing::device("d")
}

/// A key gate on the default configuration, whose clock reads `now`.
fn gate_at(now: Timestamp) -> Arc<KeyGate> {
    gate_over(crate::device::store::MemoryDeviceStore::new(), now)
}

/// [`gate_at`] over the devices `store` holds.
fn gate_over<S: crate::device::DeviceStore>(store: S, now: Timestamp) -> Arc<KeyGate> {
    let service = crate::device_key::DeviceKeyService::new(
        store,
        crate::device_key::DeviceKeyConfig::new("https://app.example"),
    )
    .expect("the default configuration");
    gate_of(service, now)
}

/// The gate of a key service, whose clock reads `now`.
fn gate_of<S: crate::device::DeviceStore>(
    service: crate::device_key::DeviceKeyService<S>,
    now: Timestamp,
) -> Arc<KeyGate> {
    let keys: Arc<dyn ErasedDeviceKeys> = Arc::new(service);
    let ring = SigningKeyRing::from_master(&crate::testing::test_key(5));
    let ending = LayerEnding {
        audit: std::sync::Arc::new(crate::session::layer::audit::UnrecordedSessionEnds::quiet()),
        ttl: std::time::Duration::from_secs(3600),
        registry: None,
    };
    KeyGate::new(
        crate::device_key::erased::HeldKeys {
            service: keys,
            routes_mounted: true,
        },
        &ring,
        Arc::new(axess_clock::testing::MockClock::at(now)),
        SameSite::Lax,
        ending,
    )
    .expect("the default policy enforces keys")
}

/// Signed in at 0 s, its last factor verified at `authn_secs`: a step-up
/// finished then.
fn authenticated(authn_secs: i64) -> AuthState {
    AuthState::Authenticated {
        user_id: user(),
        tenant_id: tenant(),
        authn_time: at(authn_secs),
        signed_in_at: at(0),
        factors_completed: Vec::new(),
        impersonator: None,
        ldap_groups: None,
        assurance: Vec::new(),
    }
}

/// Pending a factor: a step-up of a session signed in at 0 s, or a login.
fn authenticating(flow: crate::session::data::AuthFlow, admin: Option<UserId>) -> AuthState {
    AuthState::Authenticating {
        user_id: user(),
        tenant_id: tenant(),
        method_name: Arc::from("password"),
        remaining: Vec::new(),
        completed: Vec::new(),
        attempt_count: 0,
        last_attempt: None,
        ldap_groups: None,
        impersonator: admin.map(|admin| crate::session::data::Impersonation {
            admin,
            since: at(0),
        }),
        assurance: Vec::new(),
        flow,
    }
}

fn stepping_up(admin: Option<UserId>) -> AuthState {
    authenticating(
        crate::session::data::AuthFlow::StepUp {
            signed_in_at: at(0),
        },
        admin,
    )
}

/// A session in `state` on the device, proven by its token.
fn session_in(state: AuthState) -> AuthSession {
    let session = crate::testing::test_session();
    {
        let mut inner = session
            .handle()
            .0
            .try_write()
            .expect("a fresh session is unshared");
        inner.data.auth_state = state;
        inner.data.device_id = Some(device());
        inner.data.device_proven = true;
    }
    session
}

/// The registration window runs from the login: a step-up finished late in
/// it does not extend it.
#[tokio::test]
async fn the_registration_window_runs_from_the_login() {
    let gate = gate_at(at(0));
    let session = session_in(authenticated(WINDOW - 20));
    assert!(registrant(&gate, &session, at(WINDOW)).await.is_some());
    assert!(registrant(&gate, &session, at(WINDOW + 1)).await.is_none());
}

/// A session in a step-up registers as the signed-in session it is, inside
/// the window its login opened; a login in progress registers nothing.
#[tokio::test]
async fn a_session_in_a_step_up_registers_as_the_signed_in_one() {
    let gate = gate_at(at(0));
    let admin = crate::authn::ids::testing::user("admin");
    let session = session_in(stepping_up(Some(admin)));
    let who = registrant(&gate, &session, at(60))
        .await
        .expect("signed in, inside the window");
    assert_eq!(
        (who.user, who.admin, who.tenant, who.device),
        (user(), Some(admin), tenant(), device())
    );
    assert_eq!(who.owner(), &admin);
    assert!(registrant(&gate, &session, at(WINDOW + 1)).await.is_none());

    let login = session_in(authenticating(crate::session::data::AuthFlow::Login, None));
    assert!(registrant(&gate, &login, at(0)).await.is_none());
}

/// The offer a response carries, if any.
async fn offered(gate: &KeyGate, session: &AuthSession, due: OfferDue) -> Option<String> {
    let finalized = FinalizeOutcome {
        session: session.handle().0.read().await.session,
        session_changed: true,
        rotation: None,
        row: RowFate::Kept,
    };
    let mut response = axum::http::Response::new(());
    offer(Some(gate), session.handle(), &finalized, due, &mut response).await;
    let value = response.headers().get(draft::REGISTRATION_HEADER)?;
    // `(<algorithms>);path="<path>";challenge="<offer>"`
    value.to_str().ok()?.split('"').nth(3).map(str::to_owned)
}

/// An offer goes to a device this request proved, inside the login's window,
/// and to no other: a device the session only names is offered nothing, and
/// a proven one is offered nothing past the window.
#[tokio::test]
async fn an_unproven_device_or_a_past_window_carries_no_offer() {
    let signing_in = || OfferDue {
        signed_in_at_before: None,
        device_changed: false,
    };
    for (proven, now, carries) in [
        (true, WINDOW, true),
        (true, WINDOW + 1, false),
        (false, 0, false),
        (false, WINDOW + 1, false),
    ] {
        let session = session_in(authenticated(0));
        session.handle().0.write().await.data.device_proven = proven;
        let made = offered(&gate_at(at(now)), &session, signing_in()).await;
        assert_eq!(made.is_some(), carries, "proven {proven}, at {now} s");
    }
}

/// A proof on a key path answers a challenge and is judged there alone: it
/// is not read as a proof of the request too, which would count it twice
/// and serve a bound session on the strength of it. Every other request's
/// proof is read, where the service takes such proofs at all.
#[test]
fn a_proof_on_a_key_path_is_no_request_proof() {
    use axum::http::Method;

    let service = || {
        crate::device_key::DeviceKeyService::new(
            crate::device::store::MemoryDeviceStore::new(),
            crate::device_key::DeviceKeyConfig::new("https://app.example"),
        )
        .expect("the default configuration")
    };
    let taking = service()
        .with_request_proofs(
            crate::replay::MemoryJtiReplayStore::new(),
            std::time::Duration::from_secs(60),
        )
        .expect("a store that records, a lifetime in bounds");
    let (taking, refusing) = (gate_of(taking, at(0)), gate_of(service(), at(0)));
    let config = taking.keys.config();
    let (registration, refresh) = (config.registration_path(), config.refresh_path());
    let guest = crate::session::SessionData::default();
    let read = |gate: &KeyGate, method: Method, path: &str| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(draft::SESSION_ID_HEADER, identifier(&tenant(), &device()))
            .header(APP_PROOF_HEADER, "a.b.c")
            .body(Body::empty())
            .expect("a request");
        super::super::RidingProof::of(gate, &guest, &request).is_some()
    };
    assert!(read(&taking, Method::GET, "/orders"));
    assert!(read(&taking, Method::POST, "/orders"));
    assert!(read(&taking, Method::GET, refresh), "not the key route");
    assert!(!read(&taking, Method::POST, refresh));
    assert!(!read(&taking, Method::POST, registration));
    assert!(!read(&refusing, Method::GET, "/orders"), "none are taken");
}

/// A registration window or an acceptance grace too long to hold never
/// ends, on every side of the setting: the session's own reading of the
/// window, the offer cookie that carries the window's end, and a proof read
/// with the grace. A window and a grace that fit still end.
#[test]
fn a_window_or_a_grace_too_long_to_hold_never_ends() {
    use axess_clock::Until;
    use std::time::Duration;

    let (start, latest) = (at(0), Timestamp::MAX);
    let keys = KeyCookieKeys::new(&[1; 32], None);
    let rng = crate::testing::mock_random::MockRng::new(7);
    let session = SessionKey::of(&crate::session::id::SessionId::new(&rng));
    let proven = ProvenKey {
        tenant: tenant(),
        device: device(),
        thumbprint: KeyThumbprint::from_bytes([9; 32]),
    };
    let expired_proof = key_cookie::mint_proof(&keys, &proven, Until::At(start));

    for too_long in [
        Duration::MAX,
        Duration::from_secs(i64::MAX.unsigned_abs()),
        latest.since(start).unsigned_abs(),
    ] {
        // The window: the session reads it as open at the latest reading,
        // and the offer made for it holds there too.
        assert!(window_holds(start, too_long, latest), "{too_long:?}");
        let end = Until::after(start, too_long);
        assert_eq!(end, Until::Forever, "{too_long:?}");
        let offer = key_cookie::mint_offer(&keys, &session, &tenant(), &device(), end);
        assert!(
            key_cookie::offer_holds(&keys, &offer, &session, &tenant(), &device(), latest),
            "{too_long:?}"
        );
        // The grace: a proof past its expiry is accepted at the latest
        // reading.
        assert_eq!(
            key_cookie::read_proof(&keys, &expired_proof, latest, too_long),
            Some(proven),
            "{too_long:?}"
        );
    }

    // What fits ends: the window with its last second included, the offer
    // and the grace at theirs.
    let fits = Duration::from_secs(WINDOW.unsigned_abs());
    assert!(window_holds(start, fits, at(WINDOW)));
    assert!(!window_holds(start, fits, at(WINDOW + 1)));
    // A login a clock that ran ahead dated is inside while it is no further
    // ahead than the window is long.
    assert!(window_holds(at(WINDOW), fits, start));
    assert!(!window_holds(at(WINDOW + 1), fits, start));
    let offer = key_cookie::mint_offer(
        &keys,
        &session,
        &tenant(),
        &device(),
        Until::after(start, fits),
    );
    assert!(key_cookie::offer_holds(
        &keys,
        &offer,
        &session,
        &tenant(),
        &device(),
        at(WINDOW - 1)
    ));
    assert!(!key_cookie::offer_holds(
        &keys,
        &offer,
        &session,
        &tenant(),
        &device(),
        at(WINDOW)
    ));
    assert!(key_cookie::read_proof(&keys, &expired_proof, at(WINDOW - 1), fits).is_some());
    assert_eq!(
        key_cookie::read_proof(&keys, &expired_proof, at(WINDOW), fits),
        None
    );
}

/// An offer made after a step-up (the request gave the session its device)
/// expires with the window its login opened, not one the step-up would open.
#[tokio::test]
async fn the_offer_expires_with_the_logins_window() {
    let gate = gate_at(at(90));
    let session = session_in(authenticated(60));
    let due = OfferDue {
        signed_in_at_before: Some(at(0)),
        device_changed: true,
    };
    let made = offered(&gate, &session, due).await.expect("an offer");
    let key = *session.handle().0.read().await.session.key();
    let holds = |secs| {
        key_cookie::offer_holds(
            &gate.cookie_keys,
            &made,
            &key,
            &tenant(),
            &device(),
            at(secs),
        )
    };
    assert!(holds(WINDOW - 1));
    assert!(!holds(WINDOW), "the offer ends with the login's window");
}

/// A step-up, begun or finished, keeps the login's time, and a response
/// that changed nothing else carries no offer.
#[tokio::test]
async fn a_step_up_carries_no_offer() {
    let gate = gate_at(at(90));
    let due = OfferDue {
        signed_in_at_before: Some(at(0)),
        device_changed: false,
    };
    let finished = session_in(authenticated(60));
    assert_eq!(offered(&gate, &finished, due).await, None);
    let open = session_in(stepping_up(None));
    assert_eq!(offered(&gate, &open, due).await, None);
    // The request that signed the session in carries one.
    let signing_in = OfferDue {
        signed_in_at_before: None,
        device_changed: false,
    };
    assert!(offered(&gate, &finished, signing_in).await.is_some());
}

// ── A bind after the handler ─────────────────────────────────────────────

/// A session signed in at 10 s as the owner of a keyed device, on a request
/// that proved that device by its key; the store the device is in, and the
/// proven key.
async fn signed_in_on_a_proven_key() -> (
    crate::device::store::MemoryDeviceStore,
    ProvenKey,
    crate::session::extractor::AuthSession,
) {
    use crate::device::store::consistency;
    use crate::device::{DeviceStore, DeviceTrustLevel};

    let store = crate::device::store::MemoryDeviceStore::new();
    let mut row = consistency::device("keyed", 1, DeviceTrustLevel::Seen, consistency::at(0));
    row.bindings = vec![crate::device::store::key_contract::key_binding(1, 1)];
    store.save(&row, consistency::at(0)).await.unwrap();

    let proven = ProvenKey {
        tenant: consistency::tenant(),
        device: consistency::dev_id("keyed"),
        thumbprint: KeyThumbprint::from_bytes([0x11; 32]),
    };
    let session = crate::testing::test_session();
    {
        let mut inner = session.handle().0.write().await;
        inner.data.auth_state = AuthState::Authenticated {
            user_id: consistency::user(),
            tenant_id: consistency::tenant(),
            authn_time: consistency::at(10),
            signed_in_at: consistency::at(10),
            factors_completed: Vec::new(),
            impersonator: None,
            ldap_groups: None,
            assurance: Vec::new(),
        };
        inner.data.device_id = Some(proven.device);
        inner.data.device_proven = true;
        inner.data.device_key = Some(proven);
    }
    (store, proven, session)
}

/// A key proven for another tenant's device, or for another device of the
/// tenant than the session's, binds nothing, and the device it names is not
/// claimed for the person signed in: each of the two alone is enough.
#[tokio::test]
async fn a_key_proven_for_another_tenant_or_device_binds_and_claims_nothing() {
    use crate::device::DeviceStore;
    use crate::device::store::consistency;

    let elsewhere = crate::authn::ids::testing::tenant("other");
    for (what, tenant, device) in [
        ("tenant", elsewhere, consistency::dev_id("keyed")),
        (
            "device",
            consistency::tenant(),
            consistency::dev_id("other"),
        ),
    ] {
        let (store, proven, session) = signed_in_on_a_proven_key().await;
        // The device the proof names has that very key and no owner, so a
        // claim of it would succeed.
        let mut row = consistency::device(
            "keyed",
            2,
            crate::device::DeviceTrustLevel::Seen,
            consistency::at(0),
        );
        (row.id, row.tenant_id, row.user_id) = (device, tenant, None);
        row.bindings = vec![crate::device::store::key_contract::key_binding(1, 1)];
        store.save(&row, consistency::at(0)).await.unwrap();
        session.handle().0.write().await.data.device_key = Some(ProvenKey {
            tenant,
            device,
            ..proven
        });

        let gate = gate_over(store.clone(), consistency::at(10));
        super::super::bind_after_handler(&gate, session.handle()).await;

        let inner = session.handle().0.read().await;
        assert_eq!(inner.data.key_binding, None, "another {what}: not bound");
        let after = store.load(&tenant, &device).await.unwrap().expect("a row");
        assert_eq!(after.user_id, None, "another {what}: not claimed");
    }
}

/// A session signed in as the owner of a keyed device, on a request that
/// proved that device by its key, still holds a binding made for another
/// person (as a row a sign-out raced with a bind could hold): that binding
/// is not in force and does not stand in the way, so the session is bound
/// to the key of the person signed in now, for that person.
#[tokio::test]
async fn a_binding_made_for_another_person_does_not_stop_a_bind() {
    use crate::device::store::consistency;

    let (store, proven, session) = signed_in_on_a_proven_key().await;
    let gate = gate_over(store, consistency::at(10));
    session.handle().0.write().await.data.key_binding =
        Some(crate::device_key::SessionKeyBinding {
            owner: crate::authn::ids::testing::user("someone-else"),
            tenant_id: tenant(),
            device_id: device(),
            thumbprint: KeyThumbprint::from_bytes([3; 32]),
            bound_at: consistency::at(0),
        });

    super::super::bind_after_handler(&gate, session.handle()).await;

    let inner = session.handle().0.read().await;
    let bound = inner.data.key_binding.expect("the session is bound");
    assert_eq!(
        (
            bound.owner,
            bound.tenant_id,
            bound.device_id,
            bound.thumbprint
        ),
        (
            consistency::user(),
            proven.tenant,
            proven.device,
            proven.thumbprint
        ),
        "the binding is the key of the person signed in now, made for them"
    );
    assert!(inner.modified);
}

/// While the store is asked who owns the proven device, the session comes
/// to be signed in as another user, in another tenant, or under an
/// administrator: each of the three alone leaves it unbound, because the
/// owner was asked about for the person the session had before. A session
/// that stayed as it was across the same store read is bound.
#[tokio::test]
async fn a_session_that_changed_while_its_device_was_claimed_is_not_bound() {
    use crate::device::store::consistency;
    use crate::device::store::interleaving::Interleaved;
    use crate::session::data::Impersonation;

    type Change = fn(&mut UserId, &mut TenantId, &mut Option<Impersonation>);
    let cases: [(&str, Change, bool); 4] = [
        ("nothing", |_, _, _| {}, true),
        (
            "user",
            |user, _, _| *user = crate::authn::ids::testing::user("other"),
            false,
        ),
        (
            "tenant",
            |_, tenant, _| *tenant = crate::authn::ids::testing::tenant("other"),
            false,
        ),
        (
            "administrator",
            |_, _, by| {
                *by = Some(Impersonation {
                    admin: crate::authn::ids::testing::user("admin"),
                    since: consistency::at(10),
                });
            },
            false,
        ),
    ];
    for (what, change, binds) in cases {
        let (store, _, session) = signed_in_on_a_proven_key().await;
        // Every call on this store lets the change below run first, so the
        // change falls between the session's two readings.
        let gate = gate_over(Interleaved(store), consistency::at(10));
        let changing = async {
            let mut inner = session.handle().0.write().await;
            assert_eq!(inner.data.key_binding, None, "{what}: not bound yet");
            let AuthState::Authenticated {
                user_id,
                tenant_id,
                impersonator,
                ..
            } = &mut inner.data.auth_state
            else {
                panic!("the session is signed in");
            };
            change(user_id, tenant_id, impersonator);
        };
        tokio::join!(
            super::super::bind_after_handler(&gate, session.handle()),
            changing
        );
        let inner = session.handle().0.read().await;
        assert_eq!(inner.data.key_binding.is_some(), binds, "changed: {what}");
        assert_eq!(inner.modified, binds, "changed: {what}");
    }
}

/// A session that, while its registration was stored, came to be signed in
/// as another user, in another tenant, under another impersonator or on
/// another device is not bound to the key: the registrant read before the
/// write is no longer the session's. The one whose session stayed as it
/// was is bound.
#[tokio::test]
async fn a_registrant_whose_session_changed_during_the_write_is_not_bound() {
    let gate = gate_at(at(0));
    let other_user = crate::authn::ids::testing::user("other");
    let other_tenant = crate::authn::ids::testing::tenant("other");
    let admin = crate::authn::ids::testing::user("admin");
    let other_device = crate::authn::ids::testing::device("other");
    // A change to the session: the user, tenant, administrator and device
    // to change to are handed in, and each change takes the one it needs.
    type Change = fn(&mut SessionData, UserId, TenantId, UserId, DeviceId);
    let changes: [(&str, Change); 4] = [
        ("user", |data, user, _, _, _| {
            if let AuthState::Authenticated { user_id, .. } = &mut data.auth_state {
                *user_id = user;
            }
        }),
        ("tenant", |data, _, tenant, _, _| {
            if let AuthState::Authenticated { tenant_id, .. } = &mut data.auth_state {
                *tenant_id = tenant;
            }
        }),
        ("impersonator", |data, _, _, admin, _| {
            if let AuthState::Authenticated { impersonator, .. } = &mut data.auth_state {
                *impersonator = Some(crate::session::data::Impersonation {
                    admin,
                    since: at(5),
                });
            }
        }),
        ("device", |data, _, _, _, device| {
            data.device_id = Some(device)
        }),
    ];
    let thumbprint = KeyThumbprint::from_bytes([4; 32]);
    for (what, change) in changes {
        let session = session_in(authenticated(0));
        let who = registrant(&gate, &session, at(10))
            .await
            .expect("signed in, inside the window");
        {
            let mut inner = session.handle().0.write().await;
            change(
                &mut inner.data,
                other_user,
                other_tenant,
                admin,
                other_device,
            );
        }
        bind_registrant(&session, &who, thumbprint, at(10)).await;
        let inner = session.handle().0.read().await;
        assert_eq!(inner.data.key_binding, None, "changed {what}: not bound");
    }

    let session = session_in(authenticated(0));
    let who = registrant(&gate, &session, at(10))
        .await
        .expect("signed in, inside the window");
    bind_registrant(&session, &who, thumbprint, at(10)).await;
    let inner = session.handle().0.read().await;
    let bound = inner.data.key_binding.expect("unchanged: bound");
    assert_eq!(
        (
            bound.owner,
            bound.tenant_id,
            bound.device_id,
            bound.thumbprint
        ),
        (user(), tenant(), device(), thumbprint)
    );
    assert!(inner.modified);
}

/// The answer to a registration describes the cookie the browser then gets:
/// a browser that is told another name or other attributes than the cookie
/// has finds it missing, and refreshes before every request.
#[test]
fn a_registration_describes_the_cookie_it_sets() {
    use crate::device_key::{DeviceKeyConfig, DeviceKeyService};

    for config in [
        DeviceKeyConfig::new("https://app.example"),
        DeviceKeyConfig::insecure_for_local_development("http://localhost:3000"),
    ] {
        let secure = config.secure();
        let store = crate::device::store::MemoryDeviceStore::new();
        let gate = gate_of(DeviceKeyService::new(store, config).unwrap(), at(0));
        let whose = (&tenant(), &device());

        let set = gate.proof_cookie(whose, "proof".into(), 600).unwrap();
        let (pair, attributes) = set.to_str().unwrap().split_once("; ").unwrap();
        let set: std::collections::BTreeSet<_> = attributes
            .split("; ")
            .filter(|attribute| *attribute != "Max-Age=600")
            .collect();
        assert_eq!(set.contains("Secure"), secure, "{attributes}");

        let described = gate.description("t.d", whose, "https://app.example");
        let told = described["credentials"][0]["attributes"].as_str().unwrap();
        assert_eq!(
            told.split("; ").collect::<std::collections::BTreeSet<_>>(),
            set
        );
        assert_eq!(
            described,
            serde_json::json!({
                "session_identifier": "t.d",
                "refresh_url": gate.keys.config().refresh_path(),
                "scope": { "origin": "https://app.example", "include_site": false },
                "credentials": [{
                    "type": "cookie",
                    "name": pair.strip_suffix("=proof").unwrap(),
                    "attributes": told,
                }],
            })
        );
    }
}
