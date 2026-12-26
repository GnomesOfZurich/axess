// Fuzz the readers of the identifiers that arrive as text: a tenant, user or
// device id from a header or a row, a session key from a store or an audit
// row, a workload's SPIFFE ID from a token or a certificate, a trust domain,
// an issuer's label, a calendar day, and the names of step-ups and audit
// events from policies and rows.
//
// Invariant: a text that is read is one value with one written form. Written
// out, the value reads as itself, through serde too. Where a reader takes
// one spelling only, the text is that written form, so two texts never name
// one session key, day, trust domain or step-up; where it takes several (a
// UUID in capitals or in braces, a SPIFFE scheme in capitals), each of them
// reads as the same value. A text that is refused stays refused in quotes,
// with a space beside it and with a zero byte after it.
#![no_main]

use std::fmt::{Debug, Display};

use axess_clock::UtcDate;
use axess_core::authn::assurance::StepUp;
use axess_core::authn::event::{AuthEventStatus, AuthEventType, AuthFailureReason};
use axess_core::authn::ids::{DeviceId, TenantId, UserId};
use axess_core::principal::{Issuer, TrustDomain, WorkloadId};
use axess_core::session::id::{SessionId, SessionKey};
use libfuzzer_sys::fuzz_target;

/// Reads `text`, holds what is read to its written form, and answers it.
fn read_back<T: PartialEq + Debug + Display>(
    text: &str,
    read: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    let value = read(text);
    match &value {
        Some(value) => {
            let written = value.to_string();
            assert_eq!(read(&written).as_ref(), Some(value), "{text:?}");
        }
        None => {
            for other in [
                format!("\"{text}\""),
                format!(" {text}"),
                format!("{text} "),
                format!("{text}\0"),
            ] {
                assert_eq!(read(&other), None, "{text:?} is refused, {other:?} is not");
            }
        }
    }
    value
}

/// Reads `text` where a value has one spelling.
fn read_one_form<T: PartialEq + Debug + Display>(
    text: &str,
    read: impl Fn(&str) -> Option<T>,
) -> Option<T> {
    let value = read_back(text, read);
    if let Some(value) = &value {
        assert_eq!(value.to_string(), text);
    }
    value
}

/// Serde reads `text` as its own reader does.
macro_rules! through_serde {
    ($text:expr, $value:expr, $type:ty) => {
        let json = serde_json::Value::from($text);
        assert_eq!(
            serde_json::from_value::<$type>(json).ok(),
            $value,
            "{:?}",
            $text
        );
    };
}

fn uuids(text: &str) {
    let user = read_back(text, |text| UserId::try_new(text).ok());
    let tenant = read_back(text, |text| TenantId::try_new(text).ok());
    let device = read_back(text, |text| DeviceId::try_new(text).ok());
    through_serde!(text, user, UserId);
    through_serde!(text, tenant, TenantId);
    through_serde!(text, device, DeviceId);
    let bytes = user.map(|id| *id.as_bytes());
    assert_eq!(tenant.map(|id| *id.as_bytes()), bytes, "{text:?}");
    assert_eq!(device.map(|id| *id.as_bytes()), bytes, "{text:?}");
    let Some(id) = user else { return };
    let written = id.to_string();
    for other in [
        written.to_ascii_uppercase(),
        written.replace('-', ""),
        format!("{{{written}}}"),
        format!("urn:uuid:{written}"),
    ] {
        assert_eq!(UserId::try_new(&other).ok(), Some(id), "{other:?}");
    }
}

fn session_keys(text: &str) {
    let key = read_one_form(text, |text| SessionKey::try_from_hex(text).ok());
    assert_eq!(key.is_some(), {
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        text.len() == 64 && text.bytes().all(hex)
    });
    // A recorded key is a key, or the id of the session it is the key of.
    let recorded = SessionKey::from_recorded(text).ok();
    match SessionId::try_new(text) {
        Ok(id) => assert_eq!(recorded, Some(SessionKey::of(&id)), "{text:?}"),
        Err(_) => assert_eq!(recorded, key, "{text:?}"),
    }
}

fn workloads(text: &str) {
    let id = read_back(text, |text| WorkloadId::parse(text).ok());
    through_serde!(text, id, WorkloadId);
    if let Some(id) = &id {
        let (scheme, rest) = text.split_at("spiffe://".len());
        assert!(scheme.eq_ignore_ascii_case("spiffe://"), "{text:?}");
        assert_eq!(id.as_str(), format!("spiffe://{rest}"));
        let authority = rest.split('/').next().unwrap_or_default();
        assert_eq!(id.trust_domain().as_str(), authority);
        assert!(TrustDomain::new(authority).is_ok(), "{authority:?}");
        if let Ok(parts) = id.components() {
            let built = WorkloadId::build(&parts.trust_domain, parts.service, parts.tenant_slug);
            assert_eq!(built.ok().as_ref(), Some(id));
        }
    }
    let domain = read_one_form(text, |text| TrustDomain::new(text).ok());
    through_serde!(text, domain, TrustDomain);
    if let Ok(issuer) = Issuer::custom(text) {
        assert_eq!(issuer.as_str(), text);
        let json = serde_json::to_value(&issuer).expect("an issuer is JSON");
        assert_eq!(serde_json::from_value::<Issuer>(json).ok(), Some(issuer));
    }
}

fuzz_target!(|text: &str| {
    uuids(text);
    session_keys(text);
    workloads(text);
    read_one_form(text, |text| text.parse::<UtcDate>().ok());
    read_one_form(text, |text| text.parse::<StepUp>().ok());
    if let Ok(event) = text.parse::<AuthEventType>() {
        assert_eq!(event.as_str(), text);
    }
    if let Ok(status) = text.parse::<AuthEventStatus>() {
        assert_eq!(status.as_str(), text);
    }
    // An unknown reason is kept as it was written, never dropped.
    assert_eq!(AuthFailureReason::from(text).as_str(), text);
});
