//! Three-way merge of a session that two requests wrote at once.

use super::{
    AuthState, CustomLimits, LOGIN_FLOW_KEY, SESSION_DATA_VERSION, SessionData, SignedIn,
    carry_records, keep_flow, keeping_records,
};
use serde_json::{Map, Value};

/// Combine this request's changes with a write that landed meanwhile.
///
/// `base` is the row as this request loaded it, `local` the row as the
/// request left it, and `fresh` the row as the store holds it now, written
/// by a concurrent request. A field this request changed (it differs between
/// `base` and `local`) keeps the local value; every other field takes the
/// store's. The custom bag is merged key by key under the same rule, so a
/// key the concurrent request took stays taken unless this request set it
/// anew, a key this request set or removed is set or removed, and a key the
/// concurrent request added is kept. The revision and the refresh stamp are
/// the store's: the caller sets them for its write. The merged row is in
/// this release's shape, so it carries this release's version, whichever
/// version either side was read with. This request's proof of
/// its device and of its key binding stays only beside the device and the
/// binding it proved: a merged row that takes another from the stored row
/// is not proven by this request.
pub(crate) fn merge_concurrent(
    base: &SessionData,
    local: &SessionData,
    fresh: &SessionData,
) -> SessionData {
    merge(base, local, fresh, Additions::ALL)
}

/// What a merge carries over of what a concurrent request added to the row.
#[derive(Clone, Copy)]
struct Additions {
    /// The keys it added to the custom bag.
    custom: bool,
    /// The device it stamped on a row that named none, or another one, when
    /// this request loaded it.
    device: bool,
}

impl Additions {
    const ALL: Self = Self {
        custom: true,
        device: true,
    };
}

/// [`merge_concurrent`] for a rotation. One rule for what a concurrent
/// request wrote on the retired row: when the rotation changed the
/// authentication state (a login, a logout, a step-up), what it added there
/// is not carried into the new row, because the retired id may be known to
/// an attacker (an anonymous visitor could have planted it before the
/// login). That is a key it added to the custom bag, which the request
/// cleared or rebuilt on purpose, and a device it stamped that the row did
/// not name when this request loaded it. What it took stays taken: a key it
/// removed, a device it cleared.
///
/// A step-up changes the state of one sign-in and keeps its custom bag, so
/// a key a concurrent request of that session added is kept too: that
/// request was the same person's, and was told the key is stored.
pub(crate) fn merge_rotating(
    base: &SessionData,
    local: &SessionData,
    fresh: &SessionData,
) -> SessionData {
    let unchanged = local.auth_state == base.auth_state;
    let additions = Additions {
        custom: unchanged || is_same_sign_in(&base.auth_state, &local.auth_state),
        device: unchanged,
    };
    merge(base, local, fresh, additions)
}

/// Whether both states are of one signed-in session: the same person's in
/// the same tenant, since the same login. That is a session before, in and
/// after a step-up.
fn is_same_sign_in(one: &AuthState, other: &AuthState) -> bool {
    let (Some(one), Some(other)) = (one.signed_in(), other.signed_in()) else {
        return false;
    };
    let admin = |session: &SignedIn<'_>| session.impersonator.map(|by| by.admin);
    one.user_id == other.user_id
        && one.tenant_id == other.tenant_id
        && one.signed_in_at == other.signed_in_at
        && admin(&one) == admin(&other)
}

/// A session merged from two writes, its custom data within its limits.
pub(crate) struct Merged {
    /// The session, to be written.
    pub(crate) data: SessionData,
    /// The two requests' custom data does not fit in the session together:
    /// what this request set there is not in `data`.
    pub(crate) custom_lost: bool,
}

/// [`merge_concurrent`], held to `limits`.
///
/// Each request's custom data was within them when it was accepted; the two
/// together may not be. The stored bag then stands, less the keys this
/// request removed, and what this request set in it is lost
/// ([`Merged::custom_lost`]), as all its changes are when concurrent
/// requests keep writing. A request that lost the race never costs the
/// session what others stored, and a key it removed stays removed, with one
/// exception: the groups of an LDAP bind this request made may fill the row
/// beside the stored bag. The bind was answered, so it stands, and the bag
/// is cleared but for the records of the flow in flight, which a next step
/// needs.
///
/// The record of the tenant provider the session logged in through is not
/// counted and not lost: it stands or goes with the login it is of.
///
/// A login or a step-up this request began is not begun when its stamp is
/// what is lost: the state is the stored one, since the next step of a flow
/// without a stamp clears the session.
pub(crate) fn merge_concurrent_within(
    base: &SessionData,
    local: &SessionData,
    fresh: &SessionData,
    limits: CustomLimits,
) -> Merged {
    held_within(limits, base, local, |local| {
        merge_concurrent(base, local, fresh)
    })
}

/// [`merge_rotating`], held to `limits` as [`merge_concurrent_within`] is.
pub(crate) fn merge_rotating_within(
    base: &SessionData,
    local: &SessionData,
    fresh: &SessionData,
    limits: CustomLimits,
) -> Merged {
    held_within(limits, base, local, |local| {
        merge_rotating(base, local, fresh)
    })
}

/// What `merge` makes of `local`, and when its custom data is past `limits`,
/// what it makes of `local` without the custom data this request set.
fn held_within(
    limits: CustomLimits,
    base: &SessionData,
    local: &SessionData,
    merge: impl Fn(&SessionData) -> SessionData,
) -> Merged {
    let data = merge(local);
    let Some(past) = limits.refusal(&data) else {
        return Merged {
            data,
            custom_lost: false,
        };
    };
    tracing::warn!(
        measure = past.measure,
        size = past.size,
        max = past.max,
        "the custom data concurrent requests wrote does not fit in the session together; \
         what this request set there is discarded"
    );
    let stamp = |data: &SessionData| data.custom.get(LOGIN_FLOW_KEY).cloned();
    let begun = stamp(local).is_some() && stamp(local) != stamp(base);
    let state = if begun { base } else { local };
    let mut custom = only_removals(&base.custom, &local.custom);
    // The record of the tenant provider goes with the login it is of: a
    // session signed in without it reads as one of the global registration.
    // The claim on the row goes with the row.
    carry_records(&state.custom, &mut custom);
    let mut data = merge(&SessionData {
        custom,
        auth_state: state.auth_state.clone(),
        ..local.clone()
    });
    if !limits.clear_past_cap(&mut data.custom)
        && let Some(past) = limits.refusal(&data)
    {
        tracing::warn!(
            measure = past.measure,
            size = past.size,
            max = past.max,
            "the stored custom data does not fit in the session beside the groups of \
             this request's LDAP login; clearing custom data"
        );
        keep_flow(&mut data.custom);
        if limits.refusal(&data).is_some() {
            keeping_records(&mut data.custom, |custom| *custom = Value::default());
        }
    }
    Merged {
        data,
        custom_lost: true,
    }
}

/// `base` less the keys `local` no longer holds: what `local` is without
/// anything it set. A bag that `local` replaced by another JSON type is one
/// whose every key it removed.
fn only_removals(base: &Value, local: &Value) -> Value {
    let Some(base) = base.as_object() else {
        return base.clone();
    };
    let empty = Map::new();
    let local = local.as_object().unwrap_or(&empty);
    let kept = base.iter().filter(|(key, _)| local.contains_key(*key));
    Value::Object(
        kept.map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

fn merge(
    base: &SessionData,
    local: &SessionData,
    fresh: &SessionData,
    additions: Additions,
) -> SessionData {
    // The stored row's device, under the rule of `merge_rotating`: without
    // additions, one it gained after this request loaded it is not taken,
    // and the one this request loaded stands; one it cleared stays cleared.
    let fresh_device = if additions.device {
        fresh.device_id
    } else {
        fresh.device_id.and(base.device_id)
    };
    let mut merged = SessionData {
        version: SESSION_DATA_VERSION,
        auth_state: pick(&base.auth_state, &local.auth_state, &fresh.auth_state),
        fingerprint: pick(&base.fingerprint, &local.fingerprint, &fresh.fingerprint),
        device_id: pick(&base.device_id, &local.device_id, &fresh_device),
        // This request's own answers, which no stored row carries; below,
        // they are withdrawn from a device or a binding they did not prove.
        device_proven: local.device_proven,
        device_key: local.device_key,
        key_proven: local.key_proven,
        key_binding: pick(&base.key_binding, &local.key_binding, &fresh.key_binding),
        custom: merge_custom(&base.custom, &local.custom, &fresh.custom, additions.custom),
        revision: fresh.revision,
        touched_at: fresh.touched_at,
        // A claim to end the session is the store's: a request that merges
        // its changes onto a claimed row leaves the claim in place.
        ending: fresh.ending,
    };
    // `pick` chose which side's binding is the candidate: this request's
    // when it changed one, else the stored one. The candidate stays only
    // while it is in force for the merged state. A sign-out that raced a
    // bind leaves a guest, and another person's sign-in leaves that person:
    // neither keeps a binding made for someone else. A step-up that raced a
    // registration is still the owner's session, and keeps it.
    merged.drop_binding_not_in_force();
    // The device `pick` chose holds only for the person it was resolved
    // for. A row as stored has passed this judgement, so the device of
    // either side was resolved for that side's person: this request's for
    // the person it began as, which `base` holds, and the stored row's for
    // the stored row's own person. Another person's sign-in that raced a
    // stamp of the first person's device does not take that device.
    let resolved_for = if local.device_id != base.device_id {
        base.auth_state.person_at_browser()
    } else {
        fresh.auth_state.person_at_browser()
    };
    merged.drop_device_not_in_force(resolved_for.as_ref());
    // A proof is of what this request held: the device it resolved, the
    // binding it loaded. Beside a device or a binding the merge took from
    // the stored row (a concurrent request's, or none), it would prove what
    // no request proved.
    if merged.device_id != local.device_id {
        merged.device_proven = false;
        merged.device_key = None;
    }
    if merged.key_binding != local.key_binding {
        merged.key_proven = false;
    }
    merged
}

/// The local value when this request changed it, the stored one otherwise.
fn pick<T: PartialEq + Clone>(base: &T, local: &T, fresh: &T) -> T {
    if local != base {
        local.clone()
    } else {
        fresh.clone()
    }
}

/// Key-by-key merge of the custom bags. A bag that is not a JSON object (a
/// guest's `null`, or a value an application stored whole) counts as empty
/// for the keys it holds; when none of the three is an object the whole
/// value is picked like any other field.
fn merge_custom(base: &Value, local: &Value, fresh: &Value, keep_additions: bool) -> Value {
    if ![base, local, fresh].iter().any(|bag| bag.is_object()) {
        return pick(base, local, fresh);
    }
    let empty = Map::new();
    Value::Object(merge_bags(
        base.as_object().unwrap_or(&empty),
        local.as_object().unwrap_or(&empty),
        fresh.as_object().unwrap_or(&empty),
        keep_additions,
    ))
}

fn merge_bags(
    base: &Map<String, Value>,
    local: &Map<String, Value>,
    fresh: &Map<String, Value>,
    keep_additions: bool,
) -> Map<String, Value> {
    let mut merged = fresh.clone();
    if !keep_additions {
        // Only what this request holds survives, less what a concurrent
        // request took from it.
        merged = local
            .keys()
            .filter_map(|key| fresh.get(key).map(|value| (key.clone(), value.clone())))
            .collect();
    }
    for key in base.keys().chain(local.keys()) {
        let (before, after) = (base.get(key), local.get(key));
        if before == after {
            continue;
        }
        match after {
            Some(value) => {
                merged.insert(key.clone(), value.clone());
            }
            None => {
                merged.remove(key);
            }
        }
    }
    merged
}

#[cfg(test)]
mod tests;
