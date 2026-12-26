//! Tests for the load and finalize decisions added around binding rotation,
//! registry liveness and the custom-data cap.

use super::*;
use crate::authn::ids::testing as ids;
use crate::session::data::{AuthState, CustomLimits, SessionData};
use crate::session::id::{SessionId, SessionKey};
use crate::session::layer::UnknownLiveness;
use crate::session::layer::handle::{SessionHandle, SessionInner};
use crate::session::store::MemorySessionStore;
use crate::testing::mock_random::MockRng;
use crate::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_clock::testing::Shift;
use std::sync::Arc;

fn cookie_headers(
    keys: &SigningKeyRing,
    cfg: &SessionConfig,
    id: SessionId,
) -> axum::http::HeaderMap {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        axum::http::HeaderValue::from_str(&format!(
            "{}={}",
            cfg.cookie_name.as_ref(),
            keys.sign_cookie(&CookieSession::of_id(id))
        ))
        .unwrap(),
    );
    headers
}

fn authenticated() -> SessionData {
    let mut data = SessionData::default();
    data.auth_state.set_authenticated(
        ids::user("u"),
        ids::tenant("t"),
        axess_clock::testing::MockClock::reference_time(),
    );
    data
}

/// Load `data` under `cfg` with no registry; whether the session was kept.
async fn loads_as_authenticated(cfg: &SessionConfig, data: &SessionData) -> bool {
    let store = MemorySessionStore::new();
    let keys = SigningKeyRing::from_master(&[0xCC; 32]);
    let id = SessionId::new(&MockRng::new(5));
    store
        .save(&SessionKey::of(&id), data, cfg.ttl)
        .await
        .unwrap();
    let outcome = load_session(
        &store,
        &keys,
        cfg,
        &cookie_headers(&keys, cfg, id),
        Fingerprints::default(),
        &MockRng::new(1),
        &LoadPolicy::bare(),
    )
    .await;
    outcome.data.auth_state.is_authenticated()
}

/// An impersonation older than the impersonation age cap ends on its next
/// request; the user's own session of the same age, and a younger
/// impersonation, stand.
#[tokio::test]
async fn an_impersonation_older_than_its_cap_is_ended() {
    let cfg = SessionConfig::builder()
        .max_impersonation_age(Some(std::time::Duration::from_secs(3600)))
        .build();
    let now = axess_clock::testing::MockClock::reference_time();
    let mut old = authenticated();
    assert!(old.auth_state.set_impersonator(
        ids::user("admin"),
        now.minus(axess_clock::SignedDuration::hours(2))
    ));
    let mut young = authenticated();
    assert!(young.auth_state.set_impersonator(
        ids::user("admin"),
        now.minus(axess_clock::SignedDuration::minutes(5))
    ));

    assert!(loads_as_authenticated(&cfg, &authenticated()).await);
    assert!(loads_as_authenticated(&cfg, &young).await);
    assert!(
        !loads_as_authenticated(&cfg, &old).await,
        "the impersonation outlived the cap"
    );
    assert!(
        !loads_as_authenticated(&SessionConfig::default(), &old).await,
        "the default caps an impersonation at an hour"
    );
    let uncapped = SessionConfig::builder().max_impersonation_age(None).build();
    assert!(
        loads_as_authenticated(&uncapped, &old).await,
        "no cap, no end"
    );
}

/// A sign-in or an impersonation dated ahead of the clock, which was set back
/// since, has no age to hold against a cap: past the minute by which the
/// clocks of two instances may differ, the session ends as one past its cap
/// does. With no cap nothing is asked.
#[tokio::test]
async fn a_session_dated_ahead_of_the_clock_is_ended_by_its_cap() {
    let now = axess_clock::testing::MockClock::reference_time();
    let minute = axess_clock::SignedDuration::minutes(1);
    let past = axess_clock::SignedDuration::milliseconds(60_001);
    let signed_in = |ahead| {
        let mut data = SessionData::default();
        data.auth_state
            .set_authenticated(ids::user("u"), ids::tenant("t"), now.plus(ahead));
        data
    };
    let impersonated = |ahead| {
        let mut data = authenticated();
        assert!(
            data.auth_state
                .set_impersonator(ids::user("admin"), now.plus(ahead))
        );
        data
    };
    let capped = SessionConfig::default();
    let uncapped = SessionConfig::builder()
        .max_authenticated_age(None)
        .max_impersonation_age(None)
        .build();
    for (what, near, far) in [
        ("a sign-in", signed_in(minute), signed_in(past)),
        ("an impersonation", impersonated(minute), impersonated(past)),
    ] {
        assert!(loads_as_authenticated(&capped, &near).await, "{what}: near");
        assert!(!loads_as_authenticated(&capped, &far).await, "{what}: far");
        assert!(
            loads_as_authenticated(&uncapped, &far).await,
            "{what}: no cap"
        );
    }
}

/// A previous-key fingerprint match must not be accepted when this request
/// has no current-key fingerprint: it would store an empty fingerprint that
/// invalidates the session on the next request.
#[tokio::test]
async fn previous_key_match_without_a_current_fingerprint_is_a_mismatch() {
    let store = MemorySessionStore::new();
    let keys = SigningKeyRing::from_master(&[0xCC; 32]);
    let cfg = SessionConfig::default();
    let id = SessionId::new(&MockRng::new(5));
    let data = SessionData {
        fingerprint: Some("fp-old".to_string()),
        ..SessionData::default()
    };
    store
        .save(&SessionKey::of(&id), &data, cfg.ttl)
        .await
        .unwrap();
    let outcome = load_session(
        &store,
        &keys,
        &cfg,
        &cookie_headers(&keys, &cfg, id),
        Fingerprints {
            current: None,
            previous: Some("fp-old"),
        },
        &MockRng::new(1),
        &LoadPolicy::bare(),
    )
    .await;
    assert!(outcome.binding_invalidated);
    assert_ne!(outcome.data.fingerprint, Some(String::new()));
    assert!(!outcome.stored);
}

#[tokio::test]
async fn previous_key_match_with_a_current_fingerprint_restores_under_the_current_key() {
    let store = MemorySessionStore::new();
    let keys = SigningKeyRing::from_master(&[0xCC; 32]);
    let cfg = SessionConfig::default();
    let id = SessionId::new(&MockRng::new(5));
    let data = SessionData {
        fingerprint: Some("fp-old".to_string()),
        ..SessionData::default()
    };
    store
        .save(&SessionKey::of(&id), &data, cfg.ttl)
        .await
        .unwrap();
    let outcome = load_session(
        &store,
        &keys,
        &cfg,
        &cookie_headers(&keys, &cfg, id),
        Fingerprints {
            current: Some("fp-new"),
            previous: Some("fp-old"),
        },
        &MockRng::new(1),
        &LoadPolicy::bare(),
    )
    .await;
    assert!(!outcome.binding_invalidated);
    assert!(outcome.rotation_fallback_used);
    assert_eq!(outcome.data.fingerprint.as_deref(), Some("fp-new"));
}

/// The size cap applies to a session that is saved only because it was
/// regenerated, not just to one a handler modified.
#[tokio::test]
async fn oversized_custom_data_is_cleared_on_a_regenerate_without_modification() {
    let store = MemorySessionStore::new();
    let cfg = SessionConfig::builder().max_custom_bytes(64).build();
    let id = SessionId::new(&MockRng::new(3));
    let data = SessionData {
        custom: serde_json::json!({ "blob": "x".repeat(500) }),
        ..SessionData::default()
    };
    store
        .save(&SessionKey::of(&id), &data, cfg.ttl)
        .await
        .unwrap();
    let inner = SessionInner {
        session: CookieSession::of_id(id),
        data: data.into(),
        regenerate: true,
        custom_limits: CustomLimits::cap(64),
        ..SessionInner::detached(Arc::new(axess_rng::SystemRng))
    };
    let handle = SessionHandle::new(inner);
    let outcome = finalize_session(
        &store,
        &cfg,
        Reporting::unrecorded(),
        &axess_clock::testing::MockClock::at_reference(),
        &handle,
        true,
        &MockRng::new(9),
    )
    .await;
    let stored = store.load(outcome.session.key()).await.unwrap().unwrap();
    assert_eq!(stored.custom, serde_json::Value::default());
}

/// The provider a session logged in through is not the application's data:
/// without its record a tenant's session reads as one of the global
/// registration, and `oauth_for_session` would send the tenant provider's
/// tokens to a global provider of the same name.
#[cfg(feature = "oauth")]
#[tokio::test]
async fn the_login_tenant_outlives_oversized_custom_data() {
    use axess_factors::oauth::keys::LOGIN_TENANT;
    for regenerate in [true, false] {
        let store = MemorySessionStore::new();
        let cfg = SessionConfig::builder().max_custom_bytes(200).build();
        let id = SessionId::new(&MockRng::new(5));
        let record = serde_json::json!({ "provider": "sso", "tenant": ids::tenant("t1") });
        // Stored under a higher cap, as no edit leaves data past the present one.
        let data = SessionData {
            custom: serde_json::json!({
                LOGIN_TENANT: record.clone(),
                "draft": "x".repeat(500),
            }),
            ..SessionData::default()
        };
        store
            .save(&SessionKey::of(&id), &data, cfg.ttl)
            .await
            .unwrap();
        let handle = SessionHandle::new(SessionInner {
            session: CookieSession::of_id(id),
            data: data.into(),
            modified: true,
            regenerate,
            custom_limits: CustomLimits::cap(200),
            ..SessionInner::detached(Arc::new(axess_rng::SystemRng))
        });

        let outcome = finalize_session(
            &store,
            &cfg,
            Reporting::unrecorded(),
            &axess_clock::testing::MockClock::at_reference(),
            &handle,
            true,
            &MockRng::new(9),
        )
        .await;

        let stored = store.load(outcome.session.key()).await.unwrap().unwrap();
        assert_eq!(
            stored.custom,
            serde_json::json!({ LOGIN_TENANT: record }),
            "regenerate: {regenerate}"
        );
    }
}

/// The record is not counted against the application's limit: data that fits
/// on its own is neither refused nor cleared for it.
#[cfg(feature = "oauth")]
#[test]
fn the_login_tenant_takes_no_room_from_custom_data() {
    use axess_factors::oauth::keys::LOGIN_TENANT;
    let own = serde_json::json!({ "cart": "x".repeat(50) });
    let size = crate::session::data::json_byte_len(&own);
    let mut held = SessionData {
        custom: own,
        ..SessionData::default()
    };
    held.custom[LOGIN_TENANT] = serde_json::json!({ "provider": "sso" });
    let before = held.custom.clone();
    let (fits, short) = (CustomLimits::cap(size), CustomLimits::cap(size - 1));
    assert_eq!(fits.refusal(&held), None);
    assert!(!fits.clear_past_cap(&mut held.custom));
    assert_eq!(held.custom, before);
    assert!(short.refusal(&held).is_some());
    assert_eq!(short.take_past_cap(&mut held.custom), Some(before));
    assert_eq!(
        held.custom,
        serde_json::json!({ LOGIN_TENANT: { "provider": "sso" } })
    );
}

/// The size cap applies to the idle refresh too: a read-only request past
/// half the lifetime writes the row back, and an oversized custom bag loaded
/// from the store is cleared by that write.
#[tokio::test]
async fn oversized_custom_data_is_cleared_by_the_idle_refresh_write() {
    let store = MemorySessionStore::new();
    let cfg = SessionConfig::builder().max_custom_bytes(64).build();
    let id = SessionId::new(&MockRng::new(4));
    // No refresh stamp: the row is due for a refresh at once.
    let data = SessionData {
        custom: serde_json::json!({ "blob": "x".repeat(500) }),
        touched_at: None,
        ..SessionData::default()
    };
    store
        .save(&SessionKey::of(&id), &data, cfg.ttl)
        .await
        .unwrap();
    let inner = SessionInner {
        session: CookieSession::of_id(id),
        data: data.into(),
        custom_limits: CustomLimits::cap(64),
        ..SessionInner::detached(Arc::new(axess_rng::SystemRng))
    };
    let handle = SessionHandle::new(inner);
    let outcome = finalize_session(
        &store,
        &cfg,
        Reporting::unrecorded(),
        &axess_clock::testing::MockClock::at_reference(),
        &handle,
        true,
        &MockRng::new(9),
    )
    .await;
    assert!(outcome.session_changed, "the refresh writes the row");
    let stored = store.load(outcome.session.key()).await.unwrap().unwrap();
    assert_eq!(stored.custom, serde_json::Value::default());
}

/// A registry that cannot answer: no liveness, no registration, no listing.
pub(super) fn silent_registry() -> Arc<dyn SessionRegistryHandle> {
    RegistryDouble::new()
        .before(|call, _| async move {
            match call.op() {
                RegistryOp::IsValid | RegistryOp::Register | RegistryOp::ActiveSessions => {
                    Step::Fail("registry unreachable")
                }
                _ => Step::Forward,
            }
        })
        .handle()
}

/// A registry that cannot answer reports its outage from `held_sessions`,
/// which an implementation must write, and `active_sessions` reports the same
/// outage instead of an empty list that reads as "no sessions".
#[tokio::test]
async fn an_unanswering_registry_reports_its_outage_from_both_listings() {
    let user = ids::user("u");
    let registry = silent_registry();
    assert!(
        registry.held_sessions(&user).await.is_err(),
        "the outage reaches the caller that must refuse on it"
    );
    assert!(
        registry.active_sessions(&user).await.is_err(),
        "an outage is not an empty list"
    );
}

async fn load_with_silent_registry(unknown: UnknownLiveness) -> (LoadOutcome, bool, SessionId) {
    let store = MemorySessionStore::new();
    let keys = SigningKeyRing::from_master(&[0xCC; 32]);
    let cfg = SessionConfig::default();
    let id = SessionId::new(&MockRng::new(5));
    store
        .save(&SessionKey::of(&id), &authenticated(), cfg.ttl)
        .await
        .unwrap();
    let clock = axess_clock::testing::MockClock::at_reference();
    let registry = silent_registry();
    let audit: std::sync::Arc<dyn SessionEndAudit> =
        std::sync::Arc::new(crate::session::UnrecordedSessionEnds::quiet());
    let outcome = load_session(
        &store,
        &keys,
        &cfg,
        &cookie_headers(&keys, &cfg, id),
        Fingerprints::default(),
        &MockRng::new(1),
        &LoadPolicy {
            registry: Some(&registry),
            unknown,
            clock: &clock,
            metrics: None,
            audit: &audit,
        },
    )
    .await;
    let row_kept = store.load(&SessionKey::of(&id)).await.unwrap().is_some();
    (outcome, row_kept, id)
}

/// A registry that cannot answer fails closed by default: the request runs
/// as a guest, but the row stays so the session works once the registry is
/// back.
#[tokio::test]
async fn an_unanswering_registry_distrusts_the_session_but_keeps_the_row() {
    let (outcome, row_kept, _) = load_with_silent_registry(UnknownLiveness::Reject).await;
    assert!(!outcome.stored);
    assert!(!outcome.data.auth_state.is_authenticated());
    assert!(!outcome.session_ended, "the cookie is not replaced");
    assert!(row_kept);
}

#[tokio::test]
async fn an_unanswering_registry_can_be_told_to_accept() {
    let (outcome, _, id) = load_with_silent_registry(UnknownLiveness::Accept).await;
    assert!(outcome.stored);
    assert_eq!(*outcome.session.key(), SessionKey::of(&id));
    assert!(matches!(
        outcome.data.auth_state,
        AuthState::Authenticated { .. }
    ));
}

/// The request's own answers about its device are in no store and read from
/// no base, so they copy nothing; what is stored is changed on a copy, and
/// the row stays the base it was.
#[cfg(feature = "device-keys")]
#[test]
fn an_answer_copies_nothing_and_a_change_leaves_the_row() {
    let row = HeldData::from(authenticated());
    let mut load = LoadOutcome {
        data: row.clone(),
        stored: true,
        loaded_row: Some(row),
        ..LoadOutcome::guest(&MockRng::new(5), false)
    };
    load.set_key_proven(true);
    load.set_device_proof(true, None);
    assert!(load.data.key_proven && load.data.device_proven);
    let base = load.loaded_row.clone().expect("the row is still the base");
    assert!(load.data.shares_with(&base));

    load.data.fingerprint = Some("rebound".to_owned());
    load.set_key_proven(false);
    let base = load.loaded_row.expect("the row is still the base");
    assert_eq!(base.fingerprint, None, "the row as the store held it");
    assert_eq!(load.data.fingerprint.as_deref(), Some("rebound"));
    assert!(!load.data.key_proven);
}
