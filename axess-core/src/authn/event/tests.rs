//! Unit tests for [`super::AuditContext`], [`super::AuthEventType`],
//! [`super::AuthEventStatus`], [`super::AuthEvent`], and
//! [`super::AuthEventBuilder`].
//!
//! Pulled sideways from the previous in-file `#[cfg(test)] mod` block
//! so the production-vs-tests ratio in `event.rs` becomes scannable.

#![cfg(test)]

use super::*;
use crate::session::id::SessionId;
use axess_clock::testing::Shift;
use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use std::net::IpAddr;

/// The stored record a sessionless route's `RequestAudit` reads from
/// `parts`.
async fn audit_of(parts: &mut axum::http::request::Parts) -> AuditContext {
    let state = crate::stack::Stacked::<crate::stack::level::Sessionless>::new(());
    RequestAudit::from_request_parts(parts, &state)
        .await
        .expect("the parts carry the address the edge resolved")
        .record()
        .clone()
}

/// The stored record a guarded route's `RequestAudit` reads from `parts`,
/// which carry the session the session layer leaves on a request.
async fn audit_in_session(parts: &mut axum::http::request::Parts) -> AuditContext {
    let state = crate::stack::Stacked::<crate::stack::level::Guarded>::new(());
    RequestAudit::from_request_parts(parts, &state)
        .await
        .expect("the parts carry the address and the session")
        .record()
        .clone()
}

/// Request parts carrying `headers`, and the address the client-IP layer
/// resolved if there was one.
fn parts(headers: HeaderMap, resolved: Option<&str>) -> axum::http::request::Parts {
    let mut req = axum::http::Request::builder().body(()).unwrap();
    *req.headers_mut() = headers;
    if let Some(ip) = resolved {
        req.extensions_mut()
            .insert(crate::client_address::Resolved {
                ip: ip.parse().unwrap(),
                source: crate::client_address::Source::Forwarded,
                grouping: crate::client_address::Ipv6Grouping::default(),
            });
    }
    req.into_parts().0
}

#[tokio::test]
async fn audit_context_from_headers_with_all_fields() {
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", "Mozilla/5.0 TestBrowser".parse().unwrap());

    let mut p = parts(headers, Some("203.0.113.42"));
    // The typed value only exists under the feature that defines it, and so
    // does the read that finds it. Asserting both sides here is what keeps
    // this file compiling on a feature set that omits `request-id`, which
    // is most of them.
    #[cfg(feature = "request-id")]
    p.extensions
        .insert(crate::middleware::request_id::AssignedId(
            "req-abc-123".to_owned(),
        ));
    let ctx = audit_of(&mut p).await;

    assert_eq!(
        ctx.ip_address,
        Some("203.0.113.42".parse::<IpAddr>().unwrap())
    );
    assert_eq!(ctx.ip_source, IpSource::Forwarded);
    assert_eq!(ctx.user_agent.as_deref(), Some("Mozilla/5.0 TestBrowser"));
    #[cfg(feature = "request-id")]
    assert_eq!(ctx.request_id.as_deref(), Some("req-abc-123"));
    #[cfg(not(feature = "request-id"))]
    assert!(
        ctx.request_id.is_none(),
        "without `request-id` there is no layer to leave a value and no read \
         to find one"
    );
    assert!(
        ctx.geo_country.is_none(),
        "geo_country requires external lookup"
    );
    assert!(
        ctx.session_key.is_none(),
        "no session on the request means no session id"
    );
}

#[tokio::test]
async fn audit_context_missing_headers_produce_none() {
    let mut p = parts(HeaderMap::new(), Some("198.51.100.7"));
    let ctx = audit_of(&mut p).await;

    assert_eq!(
        ctx.ip_address,
        Some("198.51.100.7".parse::<IpAddr>().unwrap())
    );
    assert_eq!(ctx.ip_source, IpSource::Forwarded);
    assert!(ctx.user_agent.is_none());
    assert!(ctx.request_id.is_none());
    assert!(ctx.geo_country.is_none());
    assert!(ctx.session_key.is_none());
}

/// A request without the address the edge resolves was not served through
/// the stack's edge, or a layer rebuilt it without its extensions: the
/// record is refused, with an error line, rather than written as a row that
/// attributes no client.
#[tokio::test]
async fn a_request_without_the_edge_s_address_is_refused_with_an_error_line() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let mut p = parts(HeaderMap::new(), None);
    let state = crate::stack::Stacked::<crate::stack::level::Sessionless>::new(());
    let refused = RequestAudit::from_request_parts(&mut p, &state)
        .await
        .is_err();
    assert!(refused, "no record is built without the edge's address");
    assert!(
        capture.contains_at_level(tracing::Level::ERROR, "no client address"),
        "{:?}",
        capture.events()
    );
}

#[test]
fn event_carries_ip_and_user_agent_from_audit_context() {
    let ctx = AuditContext {
        ip_source: IpSource::Forwarded,
        trace_id: None,
        ip_address: Some("203.0.113.42".parse().unwrap()),
        user_agent: Some("TestAgent/1.0".to_string()),
        request_id: Some("req-xyz".to_string()),
        geo_country: Some("CH".to_string()),
        session_key: None,
        impersonator: None,
    };

    let event = AuthEventBuilder::attributed(
        axess_identity::testing::user("user-1"),
        axess_identity::testing::tenant("tenant-1"),
        AuthEventType::LoginAttempt,
        AuthEventStatus::Success,
    )
    .with_recorded_context(&ctx)
    .build();

    assert_eq!(event.ip_address, Some("203.0.113.42".parse().unwrap()));
    assert_eq!(event.user_agent.as_deref(), Some("TestAgent/1.0"));
    assert_eq!(event.request_id.as_deref(), Some("req-xyz"));
    assert_eq!(event.geo_country.as_deref(), Some("CH"));
}

#[test]
fn with_recorded_context_does_not_overwrite_explicit_session() {
    let sid = SessionKey::from_bytes([0x11; 32]);
    let ctx = AuditContext {
        session_key: Some(SessionKey::from_bytes([0x22; 32])),
        ..Default::default()
    };

    let event = AuthEventBuilder::attributed(
        axess_identity::testing::user("u"),
        axess_identity::testing::tenant("t"),
        AuthEventType::Authenticated,
        AuthEventStatus::Success,
    )
    .with_session(sid)
    .with_recorded_context(&ctx)
    .build();

    // The explicit session key is kept, not overwritten.
    assert_eq!(event.session_key, Some(sid));
}

/// The context's session reaches the event as it is: both are keys, so
/// nothing is parsed on the way that could drop it.
#[test]
fn with_recorded_context_copies_the_contexts_session_key() {
    let key = SessionKey::from_bytes([0x33; 32]);
    let ctx = AuditContext {
        session_key: Some(key),
        ..Default::default()
    };
    let event = AuthEventBuilder::success(AuthEventType::Authenticated)
        .with_recorded_context(&ctx)
        .build_at(at());
    assert_eq!(event.session_key, Some(key));
}

/// A request's audit record stamps the event with its address and the
/// source the address came from, its user agent, its ids and its session,
/// as the record holds them.
#[test]
fn with_request_audit_stamps_the_requests_record() {
    let key = SessionKey::from_bytes([0x44; 32]);
    let audit = RequestAudit::for_test(AuditContext {
        ip_address: Some("198.51.100.4".parse().unwrap()),
        ip_source: IpSource::Forwarded,
        user_agent: Some("probe/2.0".to_owned()),
        request_id: Some("req-4".to_owned()),
        trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
        session_key: Some(key),
        ..Default::default()
    });
    let event = AuthEventBuilder::success(AuthEventType::Authenticated)
        .with_request_audit(&audit)
        .build_at(at());
    assert_eq!(event.ip_address, Some("198.51.100.4".parse().unwrap()));
    assert_eq!(event.ip_source, IpSource::Forwarded);
    assert_eq!(event.user_agent.as_deref(), Some("probe/2.0"));
    assert_eq!(event.request_id.as_deref(), Some("req-4"));
    assert_eq!(
        event.trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
    assert_eq!(event.session_key, Some(key));
}

/// A fixed instant, so no event here reads the system clock.
fn at() -> axess_clock::Timestamp {
    axess_clock::Timestamp::from_unix_seconds(1_800_000_000).expect("in range")
}

/// An event's stored form with `session` in its `session_id` field, or with
/// no such field for `None`.
fn stored_event(session: Option<serde_json::Value>) -> serde_json::Value {
    let mut json = serde_json::to_value(
        AuthEventBuilder::success(AuthEventType::Authenticated).build_at(at()),
    )
    .expect("an event serialises");
    let fields = json.as_object_mut().expect("an object");
    match session {
        Some(value) => fields.insert("session_id".to_owned(), value),
        None => fields.remove("session_id"),
    };
    json
}

/// The texts an earlier release may have written for `id`: the four forms
/// `Uuid::parse_str` reads, each in lower and upper case.
fn recorded_forms(id: &SessionId) -> Vec<String> {
    let uuid = uuid::Uuid::from_bytes(*id.as_bytes());
    let lower = [
        uuid.hyphenated().to_string(),
        uuid.simple().to_string(),
        uuid.braced().to_string(),
        uuid.urn().to_string(),
    ];
    lower
        .iter()
        .flat_map(|form| [form.clone(), form.to_uppercase()])
        .collect()
}

/// Texts that name no session: an uppercase key, a key a digit short, a
/// key with a foreign digit, a word, the empty text.
fn no_session_texts() -> Vec<String> {
    let key = SessionKey::from_bytes([0xab; 32]).to_string();
    vec![
        key.to_uppercase(),
        key[..63].to_owned(),
        format!("{}g", &key[..63]),
        "not a session".to_owned(),
        String::new(),
    ]
}

#[test]
fn an_event_names_its_session_by_the_64_characters_of_its_key() {
    let key = SessionKey::from_bytes([0x5c; 32]);
    let event = AuthEventBuilder::success(AuthEventType::Authenticated)
        .with_session(key)
        .build_at(at());
    let json = serde_json::to_value(&event).expect("serialises");
    assert_eq!(json["session_id"], serde_json::json!(key.to_string()));
    assert_eq!(key.to_string().len(), 64);
    let read: AuthEvent = serde_json::from_value(json).expect("reads back");
    assert_eq!(read.session_key, Some(key));
}

#[test]
fn an_event_an_earlier_release_stored_reads_its_session_id_as_the_key_of_that_id() {
    let id = SessionId::from_bytes([0x17; 16]);
    for form in recorded_forms(&id) {
        let read: AuthEvent =
            serde_json::from_value(stored_event(Some(serde_json::json!(form.clone()))))
                .unwrap_or_else(|e| panic!("{form} reads: {e}"));
        assert_eq!(
            read.session_key,
            Some(SessionKey::of(&id)),
            "{form} reads as the key of its id"
        );
    }
}

/// Releases before 0.7.0 recorded no source of the address and no trace: a
/// row or a stored context of theirs reads as one that attributes no client
/// source, the value the documentation has for such rows.
#[test]
fn a_record_from_before_the_address_had_a_source_reads_as_unknown() {
    let mut event = stored_event(None);
    let mut context = stored_context(None);
    for record in [&mut event, &mut context] {
        let fields = record.as_object_mut().expect("an object");
        assert!(fields.remove("ip_source").is_some());
        assert!(fields.remove("trace_id").is_some());
        fields.insert("ip_address".to_owned(), "192.0.2.7".into());
    }

    let event: AuthEvent = serde_json::from_value(event).expect("an event reads");
    assert_eq!(event.ip_source, IpSource::Unknown);
    assert_eq!(event.ip_address, Some("192.0.2.7".parse().unwrap()));
    let context: AuditContext = serde_json::from_value(context).expect("a context reads");
    assert_eq!(context.ip_source, IpSource::Unknown);
}

#[test]
fn an_event_whose_session_is_neither_a_key_nor_an_id_is_refused() {
    for text in no_session_texts() {
        let read = serde_json::from_value::<AuthEvent>(stored_event(Some(serde_json::json!(
            text.clone()
        ))));
        assert!(read.is_err(), "{text:?} is not read as a session: {read:?}");
    }
}

#[test]
fn an_event_with_no_session_reads_none() {
    for stored in [
        stored_event(None),
        stored_event(Some(serde_json::Value::Null)),
    ] {
        let read: AuthEvent = serde_json::from_value(stored).expect("reads");
        assert_eq!(read.session_key, None);
    }
}

/// The context's stored form with `session` in its `session_id` field, or
/// with no such field for `None`.
fn stored_context(session: Option<serde_json::Value>) -> serde_json::Value {
    let mut json = serde_json::to_value(AuditContext::default()).expect("serialises");
    let fields = json.as_object_mut().expect("an object");
    match session {
        Some(value) => fields.insert("session_id".to_owned(), value),
        None => fields.remove("session_id"),
    };
    json
}

#[test]
fn an_audit_context_reads_a_key_and_an_earlier_releases_session_id_as_a_key() {
    let key = SessionKey::from_bytes([0x5c; 32]);
    let json = serde_json::to_value(AuditContext {
        session_key: Some(key),
        ..Default::default()
    })
    .expect("serialises");
    assert_eq!(json["session_id"], serde_json::json!(key.to_string()));
    let read: AuditContext = serde_json::from_value(json).expect("reads back");
    assert_eq!(read.session_key, Some(key));

    let id = SessionId::from_bytes([0x17; 16]);
    for form in recorded_forms(&id) {
        let read: AuditContext =
            serde_json::from_value(stored_context(Some(serde_json::json!(form.clone()))))
                .unwrap_or_else(|e| panic!("{form} reads: {e}"));
        assert_eq!(read.session_key, Some(SessionKey::of(&id)), "{form}");
    }
}

#[test]
fn an_audit_context_whose_session_is_neither_a_key_nor_an_id_is_refused() {
    for text in no_session_texts() {
        let read = serde_json::from_value::<AuditContext>(stored_context(Some(serde_json::json!(
            text.clone()
        ))));
        assert!(read.is_err(), "{text:?} is not read as a session: {read:?}");
    }
}

#[test]
fn an_audit_context_with_no_session_reads_none() {
    for stored in [
        stored_context(None),
        stored_context(Some(serde_json::Value::Null)),
    ] {
        let read: AuditContext = serde_json::from_value(stored).expect("reads");
        assert_eq!(read.session_key, None);
    }
}

#[test]
fn empty_audit_context_leaves_event_fields_none() {
    let ctx = AuditContext::default();
    let event = AuthEventBuilder::attributed(
        axess_identity::testing::user("u"),
        axess_identity::testing::tenant("t"),
        AuthEventType::LogoutAttempt,
        AuthEventStatus::Success,
    )
    .with_recorded_context(&ctx)
    .build();

    assert!(event.ip_address.is_none());
    assert!(event.user_agent.is_none());
    assert!(event.request_id.is_none());
    assert!(event.geo_country.is_none());
}

/// Pin every wire string for `AuthEventType::as_str` so a
/// `""`/`"xyzzy"` mutation flips an observable comparison. SOC
/// dashboards, alerting rules, and DB schemas are keyed off these
/// exact strings; silently changing them breaks the audit trail.
#[test]
fn auth_event_type_as_str_pins_wire_strings() {
    for (variant, expected) in [
        (AuthEventType::Authenticated, "authenticated"),
        (AuthEventType::LoginAttempt, "login_attempt"),
        (AuthEventType::LogoutAttempt, "logout_attempt"),
        (AuthEventType::FactorVerified, "factor_verified"),
        (AuthEventType::FactorSetup, "factor_setup"),
        (AuthEventType::FactorEnabled, "factor_enabled"),
        (AuthEventType::FactorDisabled, "factor_disabled"),
        (AuthEventType::MethodEnabled, "method_enabled"),
        (AuthEventType::MethodDisabled, "method_disabled"),
        (
            AuthEventType::PasswordResetRequested,
            "password_reset_requested",
        ),
        (AuthEventType::PasswordReset, "password_reset"),
        (AuthEventType::SessionExpired, "session_expired"),
        (AuthEventType::SessionInvalidated, "session_invalidated"),
        (AuthEventType::SignupStarted, "signup_started"),
        (AuthEventType::SignupResumed, "signup_resumed"),
        (AuthEventType::SignupCompleted, "signup_completed"),
        (AuthEventType::AccountSuspended, "account_suspended"),
        (AuthEventType::AccountActivated, "account_activated"),
        (AuthEventType::AccountDeleted, "account_deleted"),
        (AuthEventType::Impersonation, "impersonation"),
        // Device-event variants. Wire strings ARE the
        // contract with `docs/production/audit-events.md`; changing them
        // breaks SOC dashboards built against the documented
        // names.
        (AuthEventType::DeviceFirstSeen, "device_first_seen"),
        (AuthEventType::DeviceTrustGranted, "device_trust_granted"),
        (AuthEventType::DeviceRevoked, "device_revoked"),
        (AuthEventType::DevicePurged, "device_purged"),
        (AuthEventType::DeviceBindingAdded, "device_binding_added"),
        (
            AuthEventType::DeviceFingerprintMismatch,
            "device_fingerprint_mismatch",
        ),
        (AuthEventType::DeviceKeyRegistered, "device_key_registered"),
        (
            AuthEventType::DeviceKeyProofRefused,
            "device_key_proof_refused",
        ),
        (AuthEventType::SessionKeyBound, "session_key_bound"),
    ] {
        assert_eq!(variant.as_str(), expected);
        // FromStr round-trip: pins the as_str <-> from_str symmetry.
        let parsed: AuthEventType = expected.parse().expect("round-trip parse");
        assert_eq!(parsed, variant);
    }
}

/// `with_device` populates `AuthEvent::device_id`, the new
/// audit-table column. Round-trips through `build_at` (used by every
/// emit site that captures a deterministic timestamp) AND through
/// `serde_json` (the wire format `record_event` impls typically
/// serialize to). The skip-if-None serde shape keeps
/// audit rows backwards-compatible: events without a device omit
/// the field entirely rather than serialising `null`.
#[test]
fn with_device_populates_device_id_and_round_trips() {
    let device = axess_identity::testing::device("dev-abc-123");
    let event = AuthEventBuilder::success(AuthEventType::DeviceFirstSeen)
        .attributed_to(
            &axess_identity::testing::user("u"),
            &axess_identity::testing::tenant("t"),
        )
        .with_device(device)
        .build_at(axess_clock::testing::MockClock::reference_time());

    assert_eq!(event.device_id.as_ref(), Some(&device));

    // serde round-trip: the JSON form is what production audit
    // backends persist (and what this crate's tests assert
    // against). `device_id` must survive the round-trip.
    let json = serde_json::to_value(&event).expect("serialize");
    assert_eq!(
        json["device_id"],
        serde_json::to_value(device).expect("serialize device id"),
    );

    let back: AuthEvent = serde_json::from_value(json).expect("deserialize");
    assert_eq!(back.device_id, event.device_id);
}

/// Events emitted without `with_device` omit the field
/// from the JSON shape entirely (skip_serializing_if).
/// Audit-row consumers that `select * from auth_events` and
/// expected the field to be absent for legacy rows continue to
/// see the same shape for events whose call site doesn't have a
/// `device_id` to attach.
#[test]
fn event_without_device_omits_field_in_json() {
    let event = AuthEventBuilder::success(AuthEventType::LoginAttempt)
        .attributed_to(
            &axess_identity::testing::user("u"),
            &axess_identity::testing::tenant("t"),
        )
        .build();

    assert!(event.device_id.is_none());
    let json = serde_json::to_value(&event).unwrap();
    assert!(
        json.get("device_id").is_none(),
        "device_id must be skipped from JSON when None"
    );
}

/// `Display` for `AuthEventType` must produce the same wire
/// string as `as_str`. Mutation `Ok(Default::default())` would emit
/// an empty string from `format!("{e}")`, breaking every
/// `tracing::warn!(event = %e)` log line.
#[test]
fn auth_event_type_display_matches_as_str() {
    for variant in [
        AuthEventType::Authenticated,
        AuthEventType::LoginAttempt,
        AuthEventType::Impersonation,
    ] {
        let displayed = format!("{}", variant);
        assert_eq!(displayed, variant.as_str());
        assert!(!displayed.is_empty());
    }
}

/// Pin every wire string for `AuthEventStatus::as_str`.
#[test]
fn auth_event_status_as_str_pins_wire_strings() {
    for (variant, expected) in [
        (AuthEventStatus::Success, "success"),
        (AuthEventStatus::Failure, "failure"),
        (AuthEventStatus::Locked, "locked"),
        (AuthEventStatus::Expired, "expired"),
        (AuthEventStatus::Suspicious, "suspicious"),
    ] {
        assert_eq!(variant.as_str(), expected);
        let parsed: AuthEventStatus = expected.parse().expect("round-trip parse");
        assert_eq!(parsed, variant);
    }
}

/// `Display` for `AuthEventStatus` matches `as_str`.
#[test]
fn auth_event_status_display_matches_as_str() {
    for variant in [
        AuthEventStatus::Success,
        AuthEventStatus::Failure,
        AuthEventStatus::Suspicious,
    ] {
        let displayed = format!("{}", variant);
        assert_eq!(displayed, variant.as_str());
        assert!(!displayed.is_empty());
    }
}

/// The extractor must propagate the session's key from the session on the
/// request. A `Default::default()` mutation would silently lose the
/// correlation between an event and the session that produced it.
#[tokio::test]
async fn audit_context_carries_the_session_key() {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("user-agent", "AuditUA/1".parse().unwrap());

    let session = crate::testing::test_session();
    let expected = session.session_key().await;

    let mut p = parts(headers, Some("10.1.2.3"));
    // `AuthSession` extracts the `SessionHandle` the session layer put in
    // the extensions, so that is what a request has to carry.
    p.extensions.insert(session.handle().clone());
    let ctx = audit_in_session(&mut p).await;
    assert_eq!(
        ctx.session_key,
        Some(expected),
        "the extractor must fill session_key from the session's key"
    );
    assert_eq!(
        ctx.ip_address.map(|ip| ip.to_string()).as_deref(),
        Some("10.1.2.3")
    );
    assert_eq!(ctx.user_agent.as_deref(), Some("AuditUA/1"));
    assert_eq!(
        ctx.impersonator, None,
        "an ordinary session has no impersonator"
    );
}

/// A request carrying an impersonated session yields a context naming the
/// administrator, and an event built with it names them as actor unless it
/// set one itself.
#[tokio::test]
async fn audit_context_names_the_impersonator_as_actor() {
    let admin = crate::authn::ids::testing::user("admin");
    let target = crate::authn::ids::testing::user("target");
    let tenant = crate::authn::ids::testing::tenant("t");
    let session = crate::testing::test_session();
    session
        .set_authenticated(
            target,
            tenant,
            axess_clock::testing::MockClock::reference_time(),
        )
        .await;
    assert!(
        session
            .set_impersonator(admin, axess_clock::testing::MockClock::reference_time())
            .await
    );

    let mut p = parts(HeaderMap::new(), Some("10.1.2.3"));
    p.extensions.insert(session.handle().clone());
    let ctx = audit_in_session(&mut p).await;
    assert_eq!(ctx.impersonator, Some(admin));

    let event = AuthEventBuilder::success(AuthEventType::LogoutAttempt)
        .attributed_to(&target, &tenant)
        .with_recorded_context(&ctx)
        .build();
    assert_eq!(
        event.actor_id,
        Some(admin),
        "the row names the administrator"
    );

    let explicit = crate::authn::ids::testing::user("other-admin");
    let event = AuthEventBuilder::success(AuthEventType::Impersonation)
        .attributed_to(&target, &tenant)
        .with_actor(explicit)
        .with_recorded_context(&ctx)
        .build();
    assert_eq!(
        event.actor_id,
        Some(explicit),
        "an actor the event named stands"
    );
}

#[tokio::test]
async fn audit_context_takes_the_resolved_ip_and_ignores_the_header() {
    // A client-supplied `X-Real-IP` must not reach the audit row. There
    // is no longer an argument through which it could: the extractor
    // reads the resolved value and never the header.
    let mut headers = HeaderMap::new();
    headers.insert("x-real-ip", "192.0.2.5".parse().unwrap());
    headers.insert("user-agent", "Mozilla/5.0 TestBrowser".parse().unwrap());

    let resolved: IpAddr = "203.0.113.42".parse().unwrap();
    let mut p = parts(headers, Some("203.0.113.42"));
    let ctx = audit_of(&mut p).await;

    assert_eq!(
        ctx.ip_address,
        Some(resolved),
        "the resolved address wins over the header"
    );
    assert_eq!(ctx.user_agent.as_deref(), Some("Mozilla/5.0 TestBrowser"));
}

#[tokio::test]
async fn audit_context_never_takes_a_forged_header_for_a_missing_address() {
    let mut headers = HeaderMap::new();
    headers.insert("x-real-ip", "192.0.2.5".parse().unwrap());

    // No edge, so nothing resolved an address.
    let mut p = parts(headers, None);
    let state = crate::stack::Stacked::<crate::stack::level::Sessionless>::new(());
    let refused = RequestAudit::from_request_parts(&mut p, &state)
        .await
        .is_err();

    assert!(
        refused,
        "an unresolved address refuses the record, never falls back to the header"
    );
}

/// The tagged reason declared after `reason`, or `None` after the last one.
///
/// The match has no wildcard arm, so a reason added to the enum does not
/// compile until it has an arm here. That alone does not put it in the walk:
/// an arm may return `None`, or lead to a reason another arm already leads
/// to, and the reason is then never visited. Under the `rkyv` feature,
/// `the_walk_reaches_every_declared_reason` checks that the walk and `Other`
/// account for every variant the enum declares.
fn next_tagged(reason: &AuthFailureReason) -> Option<AuthFailureReason> {
    use AuthFailureReason as R;
    let next = match reason {
        R::NotActive => R::NoFactorsConfigured,
        R::NoFactorsConfigured => R::UnknownTenant,
        R::UnknownTenant => R::InvalidTenantRow,
        R::InvalidTenantRow => R::IpPolicy,
        R::IpPolicy => R::UnknownIdentifier,
        R::UnknownIdentifier => R::CrossTenantImpersonation,
        R::CrossTenantImpersonation => R::TokenRefresh,
        R::TokenRefresh => R::TokenRefreshNoToken,
        R::TokenRefreshNoToken => R::TokenRefreshUnknownProvider,
        R::TokenRefreshUnknownProvider => R::TokenRefreshProviderRejected,
        R::TokenRefreshProviderRejected => R::TokenRefreshDpopKeyMissing,
        R::TokenRefreshDpopKeyMissing => R::CeremonyExpired,
        R::CeremonyExpired => R::CsrfMismatch,
        R::CsrfMismatch => R::MissingIssuer,
        R::MissingIssuer => R::PkceVerifierInvalid,
        R::PkceVerifierInvalid => R::TokenExchange,
        R::TokenExchange => R::ProviderMismatch,
        R::ProviderMismatch => R::Impersonated,
        R::Impersonated => R::CrossTenant,
        R::CrossTenant => R::NestedImpersonation,
        R::NestedImpersonation => R::AdminNotAuthenticated,
        R::AdminNotAuthenticated => R::SessionIsNotAdmin,
        R::SessionIsNotAdmin => R::UnknownAdmin,
        R::UnknownAdmin => R::AdminNotActive,
        R::AdminNotActive => R::UnknownTarget,
        R::UnknownTarget => R::TargetLookupFailed,
        R::TargetLookupFailed => R::SessionNotRegistered,
        R::SessionNotRegistered => R::EnrolmentContext,
        R::EnrolmentContext => R::AuthnTooOld,
        R::AuthnTooOld => R::ProviderUnavailable,
        R::ProviderUnavailable => R::DpopKeyInvalid,
        R::DpopKeyInvalid => R::Throttled,
        R::Throttled => R::UserinfoNoToken,
        R::UserinfoNoToken => R::UserinfoUnknownProvider,
        R::UserinfoUnknownProvider => R::UserinfoSubjectMismatch,
        R::UserinfoSubjectMismatch => R::UserinfoProviderRejected,
        R::UserinfoProviderRejected => R::PasswordHashUnusable,
        R::PasswordHashUnusable => R::UserHandleMismatch,
        R::UserHandleMismatch => R::UserinfoDpopKeyMissing,
        R::UserinfoDpopKeyMissing => R::CeremonyTenantUnknown,
        R::CeremonyTenantUnknown | R::Other(_) => return None,
    };
    Some(next)
}

/// Every tagged reason (all but `Other`), in declaration order. The walk is
/// bounded, so a chain that loops back fails the distinct-tags test below
/// rather than running on.
fn tagged_reasons() -> Vec<AuthFailureReason> {
    std::iter::successors(Some(AuthFailureReason::NotActive), next_tagged)
        .take(256)
        .collect()
}

#[test]
fn failure_reason_round_trips_through_its_wire_string() {
    // Every variant must survive as_str -> from_str, or a reason written
    // by one version reads back as something else in the next. Equality
    // compares the tags, under which a tag missing from the parse table
    // would still pass as `Other`, so the variant is compared as well.
    let mut all = tagged_reasons();
    all.push(AuthFailureReason::Other("anything else".to_owned()));
    for reason in all {
        let wire = reason.as_str().to_owned();
        let parsed = AuthFailureReason::from(wire.as_str());
        assert_eq!(parsed, reason, "`{wire}` did not round-trip");
        assert_eq!(
            std::mem::discriminant(&parsed),
            std::mem::discriminant(&reason),
            "`{wire}` read back as another variant"
        );
    }
}

#[test]
fn the_password_passkey_and_userinfo_reasons_carry_their_tags() {
    // A dashboard and stored rows match these strings, so each is pinned.
    let pinned = [
        (AuthFailureReason::UserinfoNoToken, "userinfo_no_token"),
        (
            AuthFailureReason::UserinfoUnknownProvider,
            "userinfo_unknown_provider",
        ),
        (
            AuthFailureReason::UserinfoSubjectMismatch,
            "userinfo_subject_mismatch",
        ),
        (
            AuthFailureReason::UserinfoProviderRejected,
            "userinfo_provider_rejected",
        ),
        (
            AuthFailureReason::PasswordHashUnusable,
            "password_hash_unusable",
        ),
        (
            AuthFailureReason::UserHandleMismatch,
            "user_handle_mismatch",
        ),
        (
            AuthFailureReason::UserinfoDpopKeyMissing,
            "userinfo_dpop_key_missing",
        ),
    ];
    for (reason, tag) in pinned {
        assert_eq!(reason.as_str(), tag);
        assert_eq!(reason.to_string(), tag);
        let parsed: AuthFailureReason = tag.parse().unwrap();
        assert_eq!(
            std::mem::discriminant(&parsed),
            std::mem::discriminant(&reason),
            "`{tag}` read back as another variant"
        );
        let json = serde_json::to_string(&reason).unwrap();
        assert_eq!(json, format!("\"{tag}\""));
    }
}

#[test]
fn failure_reason_tags_are_distinct() {
    // Two variants sharing a tag would silently merge on read-back.
    let tags: Vec<String> = tagged_reasons()
        .iter()
        .map(|r| r.as_str().to_owned())
        .collect();
    let unique: std::collections::BTreeSet<_> = tags.iter().collect();
    assert_eq!(
        unique.len(),
        tags.len(),
        "duplicate wire tag among variants"
    );
}

#[test]
fn unknown_reason_becomes_other_rather_than_failing() {
    // An audit row must never be lost because this version does not know
    // the tag: a newer axess, or an adopter's own reason, still reads.
    let parsed = AuthFailureReason::from("some_reason_from_a_newer_version");
    assert_eq!(
        parsed,
        AuthFailureReason::Other("some_reason_from_a_newer_version".to_owned())
    );
    assert_eq!(parsed.as_str(), "some_reason_from_a_newer_version");
    assert!("anything".parse::<AuthFailureReason>().is_ok());
}

#[test]
fn failure_reason_serialises_as_a_plain_string() {
    // The JSON an adopter already stores must not change shape just
    // because the Rust type became an enum.
    let json = serde_json::to_string(&AuthFailureReason::UnknownTenant).unwrap();
    assert_eq!(json, r#""unknown_tenant""#);

    let back: AuthFailureReason = serde_json::from_str(r#""unknown_tenant""#).unwrap();
    assert_eq!(back, AuthFailureReason::UnknownTenant);

    // And a free-form one is still a bare string, not a tagged enum.
    let other = serde_json::to_string(&AuthFailureReason::Other("boom".into())).unwrap();
    assert_eq!(other, r#""boom""#);
}

/// The tag rkyv archives each reason under. rkyv numbers an archived variant
/// by its place in the declaration, so an archive written by an earlier
/// release reads back as the reason it was written as only while every
/// variant keeps its place: 0 to 33 are the tags 0.20.0 wrote, and each
/// variant added since takes the next number.
#[cfg(feature = "rkyv")]
fn archived_tag(reason: &AuthFailureReason) -> u8 {
    use AuthFailureReason as R;
    match reason {
        R::NotActive => 0,
        R::NoFactorsConfigured => 1,
        R::UnknownTenant => 2,
        R::InvalidTenantRow => 3,
        R::IpPolicy => 4,
        R::UnknownIdentifier => 5,
        R::CrossTenantImpersonation => 6,
        R::TokenRefresh => 7,
        R::TokenRefreshNoToken => 8,
        R::TokenRefreshUnknownProvider => 9,
        R::TokenRefreshProviderRejected => 10,
        R::TokenRefreshDpopKeyMissing => 11,
        R::CeremonyExpired => 12,
        R::CsrfMismatch => 13,
        R::MissingIssuer => 14,
        R::PkceVerifierInvalid => 15,
        R::TokenExchange => 16,
        R::ProviderMismatch => 17,
        R::Impersonated => 18,
        R::CrossTenant => 19,
        R::NestedImpersonation => 20,
        R::AdminNotAuthenticated => 21,
        R::SessionIsNotAdmin => 22,
        R::UnknownAdmin => 23,
        R::AdminNotActive => 24,
        R::UnknownTarget => 25,
        R::TargetLookupFailed => 26,
        R::SessionNotRegistered => 27,
        R::EnrolmentContext => 28,
        R::AuthnTooOld => 29,
        R::ProviderUnavailable => 30,
        R::DpopKeyInvalid => 31,
        R::Throttled => 32,
        R::Other(_) => 33,
        R::UserinfoNoToken => 34,
        R::UserinfoUnknownProvider => 35,
        R::UserinfoSubjectMismatch => 36,
        R::UserinfoProviderRejected => 37,
        R::PasswordHashUnusable => 38,
        R::UserHandleMismatch => 39,
        R::UserinfoDpopKeyMissing => 40,
        R::CeremonyTenantUnknown => 41,
    }
}

#[cfg(feature = "rkyv")]
type ArchivedReason = <AuthFailureReason as rkyv::Archive>::Archived;

/// `reason` archived, and where its tag is in the buffer: the archived enum
/// is `repr(u8)`, so the tag is its first byte, and the root object is the
/// last thing in the buffer.
#[cfg(feature = "rkyv")]
fn archived(reason: &AuthFailureReason) -> (rkyv::util::AlignedVec, usize) {
    let bytes = rkyv::to_bytes::<rkyv::rancor::Error>(reason).unwrap();
    let tag_at = bytes.len() - std::mem::size_of::<ArchivedReason>();
    (bytes, tag_at)
}

#[cfg(feature = "rkyv")]
#[test]
fn each_reason_keeps_its_archived_tag() {
    // An archive written by an earlier release, of an `AuthEvent` or an
    // analytics event, must read back as the reason it was written as.
    let mut all = tagged_reasons();
    all.push(AuthFailureReason::Other("anything else".to_owned()));
    let moved: Vec<String> = all
        .iter()
        .filter_map(|reason| {
            let (bytes, tag_at) = archived(reason);
            let (found, pinned) = (bytes[tag_at], archived_tag(reason));
            (found != pinned).then(|| format!("{reason} under {found}, pinned {pinned}"))
        })
        .collect();
    assert!(moved.is_empty(), "archived under another tag: {moved:?}");
    for reason in all {
        let (bytes, _) = archived(&reason);
        let back = rkyv::from_bytes::<AuthFailureReason, rkyv::rancor::Error>(&bytes).unwrap();
        assert_eq!(
            std::mem::discriminant(&back),
            std::mem::discriminant(&reason),
            "`{reason}` read back as another variant"
        );
        assert_eq!(back.as_str(), reason.as_str());
    }
}

#[cfg(feature = "rkyv")]
#[test]
fn the_walk_reaches_every_declared_reason() {
    // bytecheck accepts an archived tag only when a variant is declared under
    // it, so the lowest tag it refuses is the number of variants. The walked
    // reasons and `Other` must carry every tag below that one.
    let mut all = tagged_reasons();
    all.push(AuthFailureReason::Other(String::new()));
    let mut tags: Vec<u8> = all
        .iter()
        .map(|reason| {
            let (bytes, tag_at) = archived(reason);
            bytes[tag_at]
        })
        .collect();
    tags.sort_unstable();
    let reached = u8::try_from(tags.len()).unwrap();
    assert_eq!(tags, (0..reached).collect::<Vec<_>>());

    let (mut bytes, tag_at) = archived(&AuthFailureReason::Other(String::new()));
    for tag in 0..reached {
        bytes[tag_at] = tag;
        assert!(
            rkyv::access::<ArchivedReason, rkyv::rancor::Error>(&bytes).is_ok(),
            "tag {tag} refused"
        );
    }
    bytes[tag_at] = reached;
    assert!(
        rkyv::access::<ArchivedReason, rkyv::rancor::Error>(&bytes).is_err(),
        "a reason is declared under tag {reached}, which the walk does not reach"
    );
}

/// The trace id is what joins an audit row to the trace that crosses
/// services, so it has to survive the context reaching the event.
#[tokio::test]
async fn trace_id_reaches_the_event_through_the_context() {
    let ctx = AuditContext {
        trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
        ..Default::default()
    };
    let event = AuthEventBuilder::new(
        None,
        None,
        AuthEventType::LoginAttempt,
        AuthEventStatus::Failure,
    )
    .with_recorded_context(&ctx)
    .build_at(axess_clock::testing::MockClock::reference_time());
    assert_eq!(
        event.trace_id.as_deref(),
        Some("4bf92f3577b34da6a3ce929d0e0e4736")
    );
}

/// Without the `trace-context` feature there is nothing typed to read, and a
/// `traceparent` header is not a trace id until it is parsed. `None` is
/// the honest answer rather than a malformed value in a join column.
#[tokio::test]
async fn no_trace_context_means_no_trace_id() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "traceparent",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
            .parse()
            .unwrap(),
    );
    let mut p = parts(headers, Some("203.0.113.42"));
    let ctx = audit_of(&mut p).await;
    assert!(ctx.trace_id.is_none());
}

/// `X-Request-Id` is an ordinary request header, so a caller can set it to
/// anything of any length, and this value lands in an audit row. Only the
/// value the layer validated and put in the extensions is read; honouring
/// an upstream id is what `accept-client-id` is for.
#[tokio::test]
async fn a_client_supplied_request_id_header_is_not_believed() {
    let mut headers = HeaderMap::new();
    headers.insert("x-request-id", "forged-by-the-caller".parse().unwrap());

    let mut p = parts(headers, Some("203.0.113.42"));
    let ctx = audit_of(&mut p).await;

    assert!(
        ctx.request_id.is_none(),
        "a header the caller writes must not reach the audit row"
    );
}

/// A client-set `User-Agent` is bounded on every way into an audit row, on a
/// character boundary, with a marker so a cut value is recognisable.
#[tokio::test]
async fn an_oversized_user_agent_is_capped_on_every_path() {
    // Two-byte characters, so the byte limit falls inside one when odd.
    let huge = "é".repeat(10_000);
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", "x".repeat(20_000).parse().unwrap());
    let mut p = parts(headers, Some("203.0.113.42"));
    let ctx = audit_of(&mut p).await;
    let from_request = ctx.user_agent.clone().expect("present");
    assert!(
        from_request.len() <= MAX_USER_AGENT_BYTES + 3,
        "{}",
        from_request.len()
    );
    assert!(from_request.ends_with("..."));

    let built = AuthEventBuilder::new(
        None,
        None,
        AuthEventType::LoginAttempt,
        AuthEventStatus::Failure,
    )
    .with_user_agent(huge.clone())
    .build_at(axess_clock::testing::MockClock::reference_time());
    let ua = built.user_agent.expect("present");
    assert!(ua.len() <= MAX_USER_AGENT_BYTES + 3 && ua.ends_with("..."));
    assert!(ua.is_char_boundary(ua.len() - 3));

    let wide = AuditContext {
        user_agent: Some(huge),
        ..Default::default()
    };
    let via_ctx = AuthEventBuilder::new(
        None,
        None,
        AuthEventType::LoginAttempt,
        AuthEventStatus::Failure,
    )
    .with_recorded_context(&wide)
    .build_at(axess_clock::testing::MockClock::reference_time());
    assert!(via_ctx.user_agent.expect("present").len() <= MAX_USER_AGENT_BYTES + 3);

    // A short value is untouched.
    assert_eq!(cap_user_agent("curl/8".to_owned()), "curl/8");
}

/// An audit event stored as a plain list of kinds reads each as verified at
/// the event's own time; the new form round-trips.
#[test]
fn factors_completed_reads_a_plain_list_and_round_trips_the_timed_form() {
    let at = axess_clock::testing::MockClock::reference_time();
    let event = AuthEventBuilder::success(AuthEventType::Authenticated)
        .with_factors_completed(
            FactorKind::Password,
            at.minus(axess_clock::SignedDuration::hours(1)),
        )
        .with_factors_completed(FactorKind::Totp, at)
        .build_at(at);
    let timed = serde_json::to_value(&event).unwrap();
    let back: AuthEvent = serde_json::from_value(timed.clone()).unwrap();
    assert_eq!(back.factors_completed, event.factors_completed);

    let mut old = timed;
    old["factors_completed"] = serde_json::json!(["Password", "Totp"]);
    let read: AuthEvent = serde_json::from_value(old).unwrap();
    assert_eq!(
        read.factors_completed,
        vec![
            (FactorKind::Password, event.event_time),
            (FactorKind::Totp, event.event_time)
        ]
    );
}

/// A reason that happens to spell a known tag is that tag once it has been
/// through its string form: the round trip is the identity.
#[test]
fn a_reason_that_spells_a_known_tag_round_trips_as_itself() {
    let spelled = AuthFailureReason::Other("unknown_tenant".to_owned());

    let parsed = AuthFailureReason::from(spelled.as_str());
    assert_eq!(parsed, spelled);

    let json = serde_json::to_string(&spelled).unwrap();
    let back: AuthFailureReason = serde_json::from_str(&json).unwrap();
    assert_eq!(back, spelled);
    assert_eq!(back, AuthFailureReason::UnknownTenant);
}

/// What is kept, the mark of the cut included, is never longer than the
/// limit a column is sized by. A cut that falls inside a character is moved
/// back to where that character begins.
#[test]
fn a_user_agent_is_cut_before_the_character_the_limit_falls_in() {
    // 509 bytes are left before the mark: 169 * 3 + 2.
    assert_eq!(
        cap_user_agent("€".repeat(200)),
        format!("{}...", "€".repeat(169))
    );
    // An even number of bytes before the cut, which is inside a character.
    assert_eq!(
        cap_user_agent("é".repeat(400)),
        format!("{}...", "é".repeat(254))
    );
    let whole = "x".repeat(MAX_USER_AGENT_BYTES);
    assert_eq!(cap_user_agent(whole.clone()), whole);
    assert_eq!(
        cap_user_agent(whole + "x").len(),
        MAX_USER_AGENT_BYTES,
        "the mark is within the limit"
    );
}

/// An impersonated session in the middle of a step-up is still the
/// administrator's, so the request that verifies the factor records them.
#[tokio::test]
async fn audit_context_names_the_impersonator_during_a_step_up() {
    use crate::authn::factor::{FactorKind, FactorStep};

    let at = axess_clock::testing::MockClock::reference_time();
    let admin = crate::authn::ids::testing::user("admin");
    let session = crate::testing::test_session();
    session
        .set_authenticated(
            crate::authn::ids::testing::user("target"),
            crate::authn::ids::testing::tenant("t"),
            at,
        )
        .await;
    assert!(session.set_impersonator(admin, at).await);
    assert!(
        session
            .handle()
            .0
            .write()
            .await
            .data
            .auth_state
            .begin_step_up(vec![FactorStep::Required(FactorKind::Totp)])
    );

    let mut p = parts(HeaderMap::new(), Some("192.0.2.7"));
    p.extensions.insert(session.handle().clone());
    assert_eq!(audit_in_session(&mut p).await.impersonator, Some(admin));
}
