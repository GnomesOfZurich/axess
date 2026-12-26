//! The session's custom bag: the keys the library keeps in it, what a
//! login carries across, and its length as JSON.

/// Custom key under which the login service stamps the flow in flight. The
/// transition to `Authenticated` keeps it: the registration step that follows
/// reads it to check the credentials did not change meanwhile.
pub(crate) const LOGIN_FLOW_KEY: &str = "axess.login.flow";

/// Custom key under which a step-up begun for a named FIDO2 ceremony keeps
/// it, for the challenge the step's `prepare_factor` issues. A new login
/// removes it and so does the end of the step-up ([`drop_step_state`]), so it
/// never outlives its step-up.
pub(crate) const STEP_UP_CEREMONY_KEY: &str = "axess.step_up.ceremony";

/// Custom key under which the login service keeps the factor the person
/// picked at the current step of a login, with the user and the step it was
/// picked for. A passed step removes it and so does a new login, so a pick
/// never outlives the login it was made in.
pub(crate) const CHOSEN_FACTOR_KEY: &str = "axess.factor.chosen";

/// Custom key under which the login service keeps the FIDO2 authentication
/// ceremony in flight: the challenge, the keys it may be answered with and the
/// user and tenant it was issued to.
pub(crate) const FIDO2_AUTH_STATE_KEY: &str = "axess.fido2.auth_state";

/// Custom key under which the start time of the ceremony under
/// [`FIDO2_AUTH_STATE_KEY`] is kept.
pub(crate) const FIDO2_AUTH_STARTED_KEY: &str = "axess.fido2.auth_started";

/// What one step of a login or a step-up keeps: the FIDO2 challenge it had
/// issued, the factor picked at it and the ceremony a step-up chose.
pub(crate) const STEP_STATE_KEYS: [&str; 4] = [
    FIDO2_AUTH_STATE_KEY,
    FIDO2_AUTH_STARTED_KEY,
    CHOSEN_FACTOR_KEY,
    STEP_UP_CEREMONY_KEY,
];

/// Drop [`STEP_STATE_KEYS`] and keep the rest: what an earlier login or
/// step-up left for the login that begins, and what a completed step-up made.
///
/// A challenge is answered with the keys of the user it was issued to, so one
/// that stayed would let a key of one user pass the step of another, or answer
/// a later step-up that asks for a stricter ceremony. What else a completed
/// step-up leaves in the bag is the same person's: the session was signed in
/// when it began.
pub(crate) fn drop_step_state(custom: &mut serde_json::Value) {
    if let Some(custom) = custom.as_object_mut() {
        for key in STEP_STATE_KEYS {
            custom.remove(key);
        }
    }
}

/// Drop the pre-login contents of the custom bag when a session becomes
/// authenticated, keeping the key the login service owns (the flow in
/// flight) and the keys the application registered to be carried across.
///
/// State an anonymous visitor could put in a session (a cart, a locale, a
/// planted value) must not ride into the authenticated session, so the
/// default keeps nothing else. The record of the tenant provider an earlier
/// login came through goes whatever `preserved` says: it is that login's.
pub(crate) fn retain_across_login(custom: &mut serde_json::Value, preserved: &[String]) {
    match custom {
        serde_json::Value::Object(map) => {
            map.retain(|key, _| key == LOGIN_FLOW_KEY || preserved.iter().any(|p| p == key));
            #[cfg(feature = "oauth")]
            map.remove(axess_factors::oauth::keys::LOGIN_TENANT);
        }
        other => *other = serde_json::Value::default(),
    }
}

/// Drop all but the records of the login or step-up in flight, and those the
/// library keeps for the session as a whole ([`KEPT_RECORDS`]).
pub(crate) fn keep_flow(custom: &mut serde_json::Value) {
    if let Some(map) = custom.as_object_mut() {
        map.retain(|key, _| {
            is_kept_record(key)
                || [LOGIN_FLOW_KEY, STEP_UP_CEREMONY_KEY, CHOSEN_FACTOR_KEY].contains(&key.as_str())
        });
    }
}

/// Length in bytes of `value` serialized as compact JSON, counted without
/// building the string.
pub(crate) fn json_byte_len(value: &impl serde::Serialize) -> usize {
    let mut count = super::limits::Count(0);
    // A `Value` always serializes, so the error arm is unreachable; a count of
    // zero is the same fallback the size check has always used.
    if serde_json::to_writer(&mut count, value).is_err() {
        return 0;
    }
    count.0
}

/// Write `record` as the login's tenant record, in place of any there is.
/// The one write that [`keeping_records`] does not guard.
#[cfg(feature = "oauth")]
pub(crate) fn set_login_tenant(custom: &mut serde_json::Value, record: serde_json::Value) {
    if !custom.is_object() {
        *custom = serde_json::json!({});
    }
    custom[axess_factors::oauth::keys::LOGIN_TENANT] = record;
}

/// Give `to` the records of `from` that the library keeps for the session
/// as a whole ([`KEPT_RECORDS`]), or none where `from` holds none: a record
/// belongs to the state it was written with.
pub(crate) fn carry_records(from: &serde_json::Value, to: &mut serde_json::Value) {
    for key in KEPT_RECORDS {
        match from.get(key) {
            Some(record) => {
                if !to.is_object() {
                    *to = serde_json::json!({});
                }
                to[*key] = record.clone();
            }
            None => {
                if let Some(map) = to.as_object_mut() {
                    map.remove(*key);
                }
            }
        }
    }
}

/// The login's tenant record: the session logged in through `tenant`'s own
/// provider `provider`. What [`set_login_tenant`] stores and
/// [`read_login_tenant`] reads back.
#[cfg(feature = "oauth")]
pub(crate) fn login_tenant_record(
    provider: &str,
    tenant: &crate::authn::ids::TenantId,
) -> serde_json::Value {
    serde_json::json!({ "provider": provider, "tenant": tenant.to_string() })
}

/// The tenant and the provider name a login's tenant record names, or `None`
/// for one that does not read: a tenant that is not an id, a provider name
/// that is missing or empty. A record that does not read is never taken for
/// the absence of one: the caller refuses, where an absent record means the
/// global registration.
#[cfg(feature = "oauth")]
pub(crate) fn read_login_tenant(
    record: &serde_json::Value,
) -> Option<(crate::authn::ids::TenantId, String)> {
    let tenant = record
        .get("tenant")
        .and_then(|t| t.as_str())
        .and_then(|t| t.parse().ok())?;
    let provider = record
        .get("provider")
        .and_then(|p| p.as_str())
        .filter(|p| !p.is_empty())?;
    Some((tenant, provider.to_string()))
}

/// Run `f` on the custom bag without the records the library keeps in it for
/// the session as a whole, and put them back. Every edit an application makes
/// to the bag as a whole runs under it.
///
/// The record of the tenant provider the session logged in through stays as
/// long as the login does: a session without it reads as one of the global
/// registration, whose provider of the same name is not to see the tenant
/// provider's tokens. The claim of the request that finishes a login
/// ([`LoginClaim`](super::LoginClaim)) stays as long as the row does. What `f`
/// writes under their keys is dropped.
pub(crate) fn keeping_records<T>(
    custom: &mut serde_json::Value,
    f: impl FnOnce(&mut serde_json::Value) -> T,
) -> T {
    let records: Vec<_> = custom.as_object_mut().map_or_else(Vec::new, |bag| {
        KEPT_RECORDS
            .iter()
            .filter_map(|key| bag.remove_entry(*key))
            .collect()
    });
    let answer = f(custom);
    if let Some(bag) = custom.as_object_mut() {
        bag.retain(|key, _| !is_kept_record(key));
    }
    if !records.is_empty() {
        if !custom.is_object() {
            *custom = serde_json::json!({});
        }
        if let Some(bag) = custom.as_object_mut() {
            bag.extend(records);
        }
    }
    answer
}

/// Whether `key` names a record the library keeps for the session as a whole,
/// which no edit an application makes by key reaches either.
pub(crate) fn is_kept_record(key: &str) -> bool {
    KEPT_RECORDS.contains(&key)
}

/// The keys [`keeping_records`] keeps.
pub(crate) const KEPT_RECORDS: &[&str] = &[
    super::login_claim::LOGIN_CLAIM_KEY,
    #[cfg(feature = "oauth")]
    axess_factors::oauth::keys::LOGIN_TENANT,
];

#[cfg(test)]
mod tests {
    use serde_json::json;

    #[test]
    fn keep_flow_leaves_what_the_next_step_reads() {
        let mut kept = json!({
            super::LOGIN_FLOW_KEY: 1,
            super::STEP_UP_CEREMONY_KEY: 2,
            super::CHOSEN_FACTOR_KEY: 3,
        });
        for (n, key) in super::KEPT_RECORDS.iter().enumerate() {
            kept[*key] = json!(4 + n);
        }
        let mut custom = kept.clone();
        custom["cart"] = json!(99);
        super::keep_flow(&mut custom);
        assert_eq!(custom, kept);
    }

    #[test]
    fn carried_records_replace_what_the_target_held() {
        let mut from = json!({ "cart": 1 });
        let mut to = json!({ "note": 2 });
        for key in super::KEPT_RECORDS {
            from[*key] = json!("from");
            to[*key] = json!("to");
        }
        let mut carried = to.clone();
        super::carry_records(&from, &mut carried);
        for key in super::KEPT_RECORDS {
            assert_eq!(carried[*key], json!("from"));
        }
        assert_eq!(carried["note"], json!(2));
        let mut none = to.clone();
        super::carry_records(&json!({}), &mut none);
        assert_eq!(none, json!({ "note": 2 }));
        let mut fresh = serde_json::Value::Null;
        super::carry_records(&from, &mut fresh);
        assert_eq!(fresh.is_object(), !super::KEPT_RECORDS.is_empty());
    }
}
