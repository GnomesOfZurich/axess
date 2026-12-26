use super::*;
use serde_json::json;

fn with(custom: Value) -> SessionData {
    SessionData {
        custom,
        ..SessionData::default()
    }
}

/// When the tests' rows were signed in.
fn now() -> axess_clock::Timestamp {
    axess_clock::testing::MockClock::reference_time()
}

/// The person the tests' bindings are made for.
fn owner() -> crate::authn::ids::UserId {
    crate::authn::ids::testing::user("u")
}

/// A binding made for [`owner`], to the key `key`.
fn binding_to(key: u8) -> crate::device_key::SessionKeyBinding {
    crate::device_key::SessionKeyBinding {
        owner: owner(),
        tenant_id: crate::authn::ids::testing::tenant("t"),
        device_id: crate::authn::ids::testing::device("d"),
        thumbprint: crate::device_key::KeyThumbprint::from_bytes([key; 32]),
        bound_at: now(),
    }
}

/// A row signed in as `user`, holding `key_binding`.
fn signed_in_as(
    user: crate::authn::ids::UserId,
    key_binding: Option<crate::device_key::SessionKeyBinding>,
) -> SessionData {
    let mut row = SessionData {
        key_binding,
        ..SessionData::default()
    };
    row.auth_state
        .set_authenticated(user, crate::authn::ids::testing::tenant("t"), now());
    row
}

/// A row signed in as [`owner`], bound to one key or not bound.
fn bound(bound: bool) -> SessionData {
    signed_in_as(owner(), bound.then(|| binding_to(4)))
}

/// On a row that stays its owner's, the binding follows the rule of every
/// top-level field in every combination of a session that is not bound,
/// bound to one key and bound to another, under both merges: this
/// request's value when this request changed it, the stored one otherwise.
#[test]
fn the_binding_follows_the_field_rule_in_every_combination() {
    let states = [None, Some(binding_to(4)), Some(binding_to(5))];
    for base in states {
        for local in states {
            for fresh in states {
                let expected = if local == base { fresh } else { local };
                let (b, l, f) = (
                    signed_in_as(owner(), base),
                    signed_in_as(owner(), local),
                    signed_in_as(owner(), fresh),
                );
                for merged in [merge_concurrent(&b, &l, &f), merge_rotating(&b, &l, &f)] {
                    assert_eq!(
                        merged.key_binding, expected,
                        "base {base:?}, local {local:?}, fresh {fresh:?}"
                    );
                }
            }
        }
    }
}

/// A request that loaded the row before a registration bound it does not
/// write the binding away, and one that did not remove a binding never
/// drops it: the stored value stands unless this request changed it.
#[test]
fn a_binding_is_never_dropped_or_restored_by_a_request_that_did_not_change_it() {
    for rotating in [false, true] {
        let merge = if rotating {
            merge_rotating
        } else {
            merge_concurrent
        };
        // Loaded unbound, left unbound; bound meanwhile: stays bound.
        let merged = merge(&bound(false), &bound(false), &bound(true));
        assert!(merged.key_binding.is_some(), "rotating: {rotating}");
        // Loaded bound, left bound; the row is still bound.
        let merged = merge(&bound(true), &bound(true), &bound(true));
        assert!(merged.key_binding.is_some());
        // This request bound the session itself: its binding is written.
        let merged = merge(&bound(false), &bound(true), &bound(false));
        assert!(merged.key_binding.is_some());
        // Loaded bound, left bound; cleared meanwhile (a logout): the
        // binding does not come back.
        let merged = merge(&bound(true), &bound(true), &bound(false));
        assert!(merged.key_binding.is_none());
    }
}

/// A sign-out races a bind: one request loads the row unbound and clears
/// it, another binds it and writes first. The merged row is a guest's, for
/// whom no binding is in force, and holds none.
#[test]
fn a_sign_out_that_races_a_bind_leaves_no_binding() {
    let (loaded, bound_meanwhile) = (bound(false), bound(true));
    let signed_out = SessionData::default();
    for merged in [
        merge_concurrent(&loaded, &signed_out, &bound_meanwhile),
        merge_rotating(&loaded, &signed_out, &bound_meanwhile),
    ] {
        assert!(merged.auth_state.is_guest());
        assert_eq!(merged.key_binding, None);
    }
}

/// Another person's sign-in races a bind for the first: the merged row is
/// the second person's, and the first person's binding is not carried
/// into it.
#[test]
fn another_persons_sign_in_that_races_a_bind_leaves_no_binding() {
    let (loaded, bound_meanwhile) = (bound(false), bound(true));
    let other = signed_in_as(crate::authn::ids::testing::user("other"), None);
    for merged in [
        merge_concurrent(&loaded, &other, &bound_meanwhile),
        merge_rotating(&loaded, &other, &bound_meanwhile),
    ] {
        assert_eq!(merged.key_binding, None);
    }
}

/// A step-up begins while a registration binds: the step-up changed the
/// state and holds no binding of its own, the registration wrote one, and
/// the merged row, still the owner's session, keeps it.
#[test]
fn a_step_up_that_races_a_registration_keeps_the_binding() {
    let (loaded, bound_meanwhile) = (bound(false), bound(true));
    let mut stepping_up = loaded.clone();
    assert!(stepping_up.auth_state.begin_step_up(Vec::new()));
    for merged in [
        merge_concurrent(&loaded, &stepping_up, &bound_meanwhile),
        merge_rotating(&loaded, &stepping_up, &bound_meanwhile),
    ] {
        assert!(merged.auth_state.is_authenticating());
        assert_eq!(merged.key_binding, Some(binding_to(4)));
    }
}

#[test]
fn a_key_the_concurrent_request_took_stays_taken() {
    let base = with(json!({"ceremony": "s", "cart": 0}));
    let mut local = base.clone();
    local.custom["cart"] = json!(1);
    let fresh = with(json!({"cart": 0}));
    let merged = merge_concurrent(&base, &local, &fresh);
    assert_eq!(merged.custom, json!({"cart": 1}));
}

#[test]
fn a_key_this_request_set_or_removed_wins_and_concurrent_additions_are_kept() {
    let base = with(json!({"a": 1, "b": 1, "c": 1}));
    let local = with(json!({"a": 2, "c": 1, "mine": true}));
    let fresh = with(json!({"a": 1, "b": 9, "c": 9, "theirs": true}));
    let merged = merge_concurrent(&base, &local, &fresh);
    assert_eq!(
        merged.custom,
        json!({"a": 2, "c": 9, "mine": true, "theirs": true})
    );
}

#[test]
fn a_key_set_anew_by_this_request_survives_a_concurrent_take() {
    let base = with(json!({"ceremony": "old"}));
    let local = with(json!({"ceremony": "new"}));
    let fresh = with(json!({}));
    assert_eq!(
        merge_concurrent(&base, &local, &fresh).custom,
        json!({"ceremony": "new"})
    );
}

#[test]
fn a_guest_bag_counts_as_empty() {
    let base = with(Value::Null);
    let local = with(json!({"mine": 1}));
    let fresh = with(json!({"theirs": 2}));
    assert_eq!(
        merge_concurrent(&base, &local, &fresh).custom,
        json!({"mine": 1, "theirs": 2})
    );
    let untouched = merge_concurrent(&base, &base, &base);
    assert_eq!(untouched.custom, Value::Null);
}

/// A rotation that changed the authentication state rebuilt the bag on
/// purpose: a key a concurrent request added to the retired row is not
/// carried over, while one this request holds keeps the stored value. A
/// rotation that left the authentication state alone keeps the addition.
#[test]
fn a_rotation_that_changed_the_authentication_drops_concurrent_additions() {
    let base = with(json!({"cart": 1}));
    let fresh = with(json!({"cart": 2, "planted": true}));
    let mut signed_in = base.clone();
    signed_in.auth_state.set_authenticated(
        crate::authn::ids::testing::user("u"),
        crate::authn::ids::testing::tenant("t"),
        axess_clock::testing::MockClock::reference_time(),
    );
    assert_eq!(
        merge_rotating(&base, &signed_in, &fresh).custom,
        json!({"cart": 2})
    );
    assert_eq!(
        merge_rotating(&base, &base, &fresh).custom,
        json!({"cart": 2, "planted": true})
    );
}

#[test]
fn top_level_fields_follow_the_same_rule_and_the_stored_revision_is_kept() {
    let base = SessionData::default();
    let mut local = base.clone();
    local.fingerprint = Some("mine".into());
    let mut fresh = base.clone();
    fresh.auth_state.set_authenticated(
        crate::authn::ids::testing::user("u"),
        crate::authn::ids::testing::tenant("t"),
        axess_clock::testing::MockClock::reference_time(),
    );
    fresh.revision = 7;
    let merged = merge_concurrent(&base, &local, &fresh);
    assert_eq!(merged.fingerprint.as_deref(), Some("mine"));
    assert!(merged.auth_state.is_authenticated());
    assert_eq!(merged.revision, 7);
}

/// The first person's row names no device. This request turns the session
/// into another person's and leaves the device alone, while a concurrent
/// request of the same row stamps a device it resolved for the first
/// person: the merged row is the other person's and names no device.
#[test]
fn a_device_stamped_for_the_first_person_is_not_carried_to_another() {
    let other = crate::authn::ids::testing::user("other");
    let loaded = signed_in_as(owner(), None);
    let signed_in_by_other = signed_in_as(other, None);
    let mut stamped = loaded.clone();
    stamped.device_id = Some(crate::authn::ids::testing::device("d"));
    for merged in [
        merge_concurrent(&loaded, &signed_in_by_other, &stamped),
        merge_rotating(&loaded, &signed_in_by_other, &stamped),
    ] {
        assert_eq!(merged.auth_state.person_at_browser(), Some(other));
        assert_eq!(merged.device_id, None);
    }
}

/// The other way round: this request stamps a device it resolved for the
/// first person, while a concurrent request turns the session into another
/// person's. The merged row is the other person's and does not name the
/// first one's device; a device the concurrent request resolved for the
/// person it signed in stays with that person.
#[test]
fn a_device_this_request_stamped_is_not_carried_to_a_person_signed_in_meanwhile() {
    let other = crate::authn::ids::testing::user("other");
    let others_device = Some(crate::authn::ids::testing::device("other-d"));
    let loaded = signed_in_as(owner(), None);
    let mut stamped = loaded.clone();
    stamped.device_id = Some(crate::authn::ids::testing::device("d"));
    let mut signed_in_by_other = signed_in_as(other, None);

    let merged = merge_concurrent(&loaded, &stamped, &signed_in_by_other);
    assert_eq!(merged.auth_state.person_at_browser(), Some(other));
    assert_eq!(merged.device_id, None);

    signed_in_by_other.device_id = others_device;
    let merged = merge_concurrent(&loaded, &loaded, &signed_in_by_other);
    assert_eq!(merged.auth_state.person_at_browser(), Some(other));
    assert_eq!(merged.device_id, others_device);
}

/// While this request keeps the person (it leaves the state alone, or
/// begins a step-up), a device a concurrent request stamped is taken from
/// the stored row, as any field this request did not change is. A step-up
/// that rotates the id changed the state, and does not carry what was
/// added to the retired row, the device included.
#[test]
fn a_device_stamped_meanwhile_stays_while_the_person_does() {
    let device = Some(crate::authn::ids::testing::device("d"));
    let loaded = signed_in_as(owner(), None);
    let mut stepping_up = loaded.clone();
    assert!(stepping_up.auth_state.begin_step_up(Vec::new()));
    let mut stamped = loaded.clone();
    stamped.device_id = device;
    for local in [loaded.clone(), stepping_up.clone()] {
        assert_eq!(
            merge_concurrent(&loaded, &local, &stamped).device_id,
            device
        );
    }
    assert_eq!(merge_rotating(&loaded, &loaded, &stamped).device_id, device);
    assert_eq!(
        merge_rotating(&loaded, &stepping_up, &stamped).device_id,
        None
    );
}

/// A rotation that changed the authentication state does not carry a device
/// a concurrent request stamped on the retired row, as it does not carry a
/// key that request added to the custom bag: a login completed on a guest's
/// row leaves out a device planted on it meanwhile, and keeps the device
/// the row named when this request loaded it, which the request took as
/// the browser's. A device the concurrent request cleared stays cleared. A
/// rotation that left the state alone takes the stamp, as a write of an
/// unrotated session does.
#[test]
fn a_rotation_that_changed_the_authentication_does_not_carry_a_device_stamped_meanwhile() {
    let (planted, browsers) = (
        Some(crate::authn::ids::testing::device("planted")),
        Some(crate::authn::ids::testing::device("d")),
    );
    let guest = SessionData::default();
    let stamped = SessionData {
        device_id: planted,
        ..SessionData::default()
    };
    let signed_in = signed_in_as(owner(), None);
    assert_eq!(merge_rotating(&guest, &signed_in, &stamped).device_id, None);

    let on_the_browser = SessionData {
        device_id: browsers,
        ..SessionData::default()
    };
    let mut signed_in_on_it = signed_in.clone();
    signed_in_on_it.device_id = browsers;
    assert_eq!(
        merge_rotating(&on_the_browser, &signed_in_on_it, &stamped).device_id,
        browsers
    );
    assert_eq!(
        merge_rotating(&on_the_browser, &signed_in_on_it, &guest).device_id,
        None
    );

    assert_eq!(merge_rotating(&guest, &guest, &stamped).device_id, planted);
}

/// A step-up of `loaded`, whose one step is a one-time code.
fn stepping_up(loaded: &SessionData) -> SessionData {
    use crate::authn::factor::{FactorKind, FactorStep};
    let mut local = loaded.clone();
    let step = vec![FactorStep::Required(FactorKind::Totp)];
    assert!(local.auth_state.begin_step_up(step));
    local
}

/// `pending` with its one-time code verified.
fn verified(pending: &SessionData) -> SessionData {
    let mut local = pending.clone();
    let proof = crate::authn::assurance::FactorAssurance::for_kind(
        crate::authn::factor::FactorKind::Totp,
        now(),
    );
    let outcome = local.auth_state.advance_factor(proof);
    assert_eq!(outcome, crate::session::data::AdvanceOutcome::Completed);
    local
}

/// A completed step-up rotates the id of a session that stays the same
/// person's: what another of their requests stored in it meanwhile, and was
/// told is stored, moves to the new row. What a visitor's request added
/// while a login completed does not, for the same user included.
#[test]
fn a_completed_step_up_keeps_what_a_concurrent_request_stored() {
    let mut signed_in = signed_in_as(owner(), None);
    signed_in.custom = json!({"theme": "dark"});
    let pending = stepping_up(&signed_in);
    let mut stored = pending.clone();
    stored.custom = json!({"theme": "dark", "cart": ["a-17"]});

    let merged = merge_rotating(&pending, &verified(&pending), &stored);
    assert!(merged.auth_state.is_authenticated());
    assert_eq!(merged.custom, stored.custom);

    let mut logging_in = with(json!({}));
    logging_in.auth_state.begin_authenticating(
        owner(),
        crate::authn::ids::testing::tenant("t"),
        "code".into(),
        vec![crate::authn::factor::FactorStep::Required(
            crate::authn::factor::FactorKind::Totp,
        )],
    );
    let mut planted = logging_in.clone();
    planted.custom = json!({"planted": 1});
    let merged = merge_rotating(&logging_in, &verified(&logging_in), &planted);
    assert!(merged.auth_state.is_authenticated());
    assert_eq!(merged.custom, json!({}));
}

/// A rotation into another sign-in takes nothing a concurrent request added
/// to the retired row: not into another person's session, nor another
/// tenant's, nor a later login's, nor one under another administrator.
#[test]
fn a_rotation_into_another_sign_in_drops_concurrent_additions() {
    use crate::authn::ids::testing::{tenant, user};
    let signed_in = |person, of, at, admin: Option<&str>| {
        let mut row = with(json!({}));
        row.auth_state
            .set_authenticated(user(person), tenant(of), at);
        if let Some(admin) = admin {
            assert!(row.auth_state.set_impersonator(user(admin), now()));
        }
        row
    };
    let later = now()
        .checked_add(axess_clock::SignedDuration::seconds(1))
        .expect("in range");
    let base = signed_in("u", "t", now(), Some("admin"));
    let mut stored = base.clone();
    stored.custom = json!({"planted": 1});
    for (differs, local) in [
        ("person", signed_in("other", "t", now(), Some("admin"))),
        ("tenant", signed_in("u", "other", now(), Some("admin"))),
        ("login", signed_in("u", "t", later, Some("admin"))),
        ("administrator", signed_in("u", "t", now(), Some("other"))),
        ("impersonation", signed_in("u", "t", now(), None)),
    ] {
        let merged = merge_rotating(&base, &local, &stored);
        assert_eq!(merged.auth_state, local.auth_state, "another {differs}");
        assert_eq!(merged.custom, json!({}), "another {differs}");
    }
}

/// This request proved its device and left it alone, while a concurrent
/// request stamped another device on the row, unproven: the merged row
/// names the stored device, and this request's proof (its flag and its
/// key) does not make that device proven. With the device unchanged on the
/// stored row, the proof stays.
#[test]
fn a_device_taken_from_the_stored_row_is_not_proven_by_this_request() {
    let (mine, theirs) = (
        crate::authn::ids::testing::device("d1"),
        crate::authn::ids::testing::device("d2"),
    );
    let mut loaded = signed_in_as(owner(), None);
    loaded.device_id = Some(mine);
    let mut proven = loaded.clone();
    proven.device_proven = true;
    proven.device_key = Some(crate::device_key::ProvenKey {
        tenant: crate::authn::ids::testing::tenant("t"),
        device: mine,
        thumbprint: crate::device_key::KeyThumbprint::from_bytes([4; 32]),
    });
    let mut stamped = loaded.clone();
    stamped.device_id = Some(theirs);
    let mut touched = loaded.clone();
    touched.custom = json!({"cart": 1});
    for merge_rows in [merge_concurrent, merge_rotating] {
        let merged = merge_rows(&loaded, &proven, &stamped);
        assert_eq!(merged.device_id, Some(theirs));
        assert!(!merged.device_proven);
        assert_eq!(merged.device_key, None);

        let merged = merge_rows(&loaded, &proven, &touched);
        assert_eq!(merged.device_id, Some(mine));
        assert!(merged.device_proven);
        assert_eq!(merged.device_key, proven.device_key);
    }
}

/// This request proved the key of the binding it loaded, while a
/// concurrent request bound the row to another key: the merged row holds
/// the stored binding, which this request's proof does not prove. With the
/// binding unchanged on the stored row, the proof stays.
#[test]
fn a_binding_taken_from_the_stored_row_is_not_proven_by_this_request() {
    let loaded = bound(true);
    let mut proved = loaded.clone();
    proved.key_proven = true;
    let rebound = signed_in_as(owner(), Some(binding_to(5)));
    let mut touched = loaded.clone();
    touched.custom = json!({"cart": 1});
    for merge_rows in [merge_concurrent, merge_rotating] {
        let merged = merge_rows(&loaded, &proved, &rebound);
        assert_eq!(merged.key_binding, Some(binding_to(5)));
        assert!(!merged.key_proven);

        assert!(merge_rows(&loaded, &proved, &touched).key_proven);
    }
}

/// A merged row is in this release's shape, so it carries this release's
/// version, whichever version the stored row was written with: a newer
/// release's label on the stored row is not kept, and neither is one this
/// request set.
#[test]
fn a_merged_row_carries_this_releases_version() {
    let base = SessionData::default();
    let newer = super::super::SESSION_DATA_VERSION + 1;
    let fresh = SessionData {
        version: newer,
        ..base.clone()
    };
    for merged in [
        merge_concurrent(&base, &base, &fresh),
        merge_rotating(&base, &base, &fresh),
        merge_concurrent(&fresh, &base, &fresh),
    ] {
        assert_eq!(merged.version, super::super::SESSION_DATA_VERSION);
    }
}

/// What `limits` make of two requests' bags on one that holds `base`, under
/// both merges: the bag stored, and whether this request's part was lost.
fn within(cap: usize, base: Value, local: Value, fresh: Value) -> [(Value, bool); 2] {
    let (base, local, fresh) = (with(base), with(local), with(fresh));
    let limits = CustomLimits::cap(cap);
    [
        merge_concurrent_within(&base, &local, &fresh, limits),
        merge_rotating_within(&base, &local, &fresh, limits),
    ]
    .map(|merged| (merged.data.custom, merged.custom_lost))
}

/// Two bags, each within the cap, that pass it together: what the other
/// request stored stays, what this one set is lost and said to be, and a key
/// this one removed stays removed.
#[test]
fn a_merge_past_the_cap_keeps_what_is_stored() {
    let base = json!({"spent": 1, "cart": "old"});
    let local = json!({"cart": "mine", "note": "x".repeat(40)});
    let fresh = json!({"spent": 1, "cart": "theirs", "their": "y".repeat(40)});
    let together = json!({"cart": "mine", "note": "x".repeat(40), "their": "y".repeat(40)});
    let stored = json!({"cart": "theirs", "their": "y".repeat(40)});
    let cap = super::super::json_byte_len(&together);

    assert_eq!(
        within(cap, base.clone(), local.clone(), fresh.clone()),
        [(together.clone(), false), (together, false)]
    );
    assert_eq!(
        within(cap - 1, base, local, fresh),
        [(stored.clone(), true), (stored, true)]
    );
}

/// Only the custom data is lost: every other change of this request is in
/// the merged session.
#[test]
fn a_merge_past_the_cap_keeps_the_other_changes() {
    let base = with(json!({}));
    let mut local = signed_in_as(owner(), Some(binding_to(4)));
    local.custom = json!({"a": "x".repeat(40)});
    let fresh = with(json!({"b": "y".repeat(40)}));
    let merged = merge_concurrent_within(&base, &local, &fresh, CustomLimits::cap(64));
    assert!(merged.custom_lost);
    assert_eq!(merged.data.custom, fresh.custom);
    assert_eq!(merged.data.auth_state, local.auth_state);
    assert_eq!(merged.data.key_binding, local.key_binding);
}

/// A request that cleared the bag, or put another JSON type in its place,
/// removed every key it had loaded.
#[test]
fn only_the_removals_of_a_cleared_bag_are_kept() {
    let base = json!({"a": 1, "b": 2});
    assert_eq!(
        only_removals(&base, &json!({"b": 3, "c": 4})),
        json!({"b": 2})
    );
    assert_eq!(only_removals(&base, &Value::Null), json!({}));
    assert_eq!(only_removals(&Value::Null, &json!({"c": 4})), Value::Null);
}

/// A flow whose stamp is lost is not begun: without its stamp the next step
/// would clear the session, and what the other request stored with it.
#[test]
fn a_flow_that_loses_its_stamp_to_the_cap_is_not_begun() {
    let stamp = |mut local: SessionData| {
        local.custom[crate::session::data::LOGIN_FLOW_KEY] = json!("s".repeat(40));
        local
    };
    let mut signed_in = signed_in_as(owner(), None);
    signed_in.custom = json!({});
    let step_up = stamp(stepping_up(&signed_in));
    let mut stored = signed_in.clone();
    stored.custom = json!({"cart": "y".repeat(40)});

    for merge in [merge_concurrent_within, merge_rotating_within] {
        let merged = merge(&signed_in, &step_up, &stored, CustomLimits::cap(80));
        assert!(merged.custom_lost);
        assert_eq!(merged.data.custom, stored.custom);
        assert_eq!(merged.data.auth_state, signed_in.auth_state);
    }
}

/// The record of the tenant provider goes with the login it is of. A login
/// that loses what else it set keeps its own, a login through a global
/// provider keeps none of an earlier one, and a flow that is not begun
/// leaves the one of the session it did not begin on.
#[cfg(feature = "oauth")]
#[test]
fn a_merge_past_the_cap_keeps_the_login_tenant_with_its_login() {
    use axess_factors::oauth::keys::LOGIN_TENANT;
    let (earlier, own) = (json!({"tenant": "earlier"}), json!({"tenant": "own"}));
    let mut signed_in = signed_in_as(owner(), None);
    signed_in.custom = json!({ LOGIN_TENANT: earlier });
    let mut stored = signed_in.clone();
    stored.custom["cart"] = json!("y".repeat(40));
    let login = |custom: Value| {
        let mut local = signed_in_as(crate::authn::ids::testing::user("next"), None);
        local.custom = custom;
        local
    };
    let mut step_up = stepping_up(&signed_in);
    step_up.custom = json!({ crate::session::data::LOGIN_FLOW_KEY: "s".repeat(40) });

    for merge in [merge_concurrent_within, merge_rotating_within] {
        for (local, kept) in [
            (
                login(json!({ LOGIN_TENANT: own, "mine": "x".repeat(70) })),
                Some(&own),
            ),
            (login(json!({ "mine": "x".repeat(70) })), None),
            (step_up.clone(), Some(&earlier)),
        ] {
            let merged = merge(&signed_in, &local, &stored, CustomLimits::cap(60));
            assert!(merged.custom_lost);
            assert_eq!(merged.data.custom.get(LOGIN_TENANT), kept);
            assert_eq!(merged.data.custom.get("mine"), None);
        }
    }
}

/// The custom data goes when it does not fit beside the groups of a login,
/// and the record of the login's tenant provider does not.
#[cfg(all(feature = "oauth", feature = "ldap"))]
#[test]
fn the_groups_of_a_login_do_not_cost_it_its_login_tenant() {
    use axess_factors::oauth::keys::LOGIN_TENANT;
    let record = json!({"tenant": "own"});
    let base = signed_in_as(owner(), None);
    let mut local = base.clone();
    local.custom = json!({ LOGIN_TENANT: record });
    if let crate::session::data::AuthState::Authenticated { ldap_groups, .. } =
        &mut local.auth_state
    {
        *ldap_groups = Some(vec!["g".repeat(100); 5]);
    }
    let mut fresh = base.clone();
    fresh.custom = json!({"cart": "y".repeat(600)});
    let row = super::super::LIBRARY_ROW_BYTES + 1_000;
    let limits = CustomLimits::within_row(0, Some(row)).expect("fits");

    let merged = merge_concurrent_within(&base, &local, &fresh, limits);
    assert!(merged.custom_lost);
    assert_eq!(merged.data.custom, json!({ LOGIN_TENANT: record }));
}

/// A step-up that completes takes its stamp away and stays completed when
/// the custom data it set is lost: only a flow this request began goes with
/// its stamp.
#[test]
fn a_completed_step_up_stays_completed_when_its_custom_data_is_lost() {
    let mut pending = stepping_up(&signed_in_as(owner(), None));
    pending.custom = json!({LOGIN_FLOW_KEY: "s"});
    let mut completed = verified(&pending);
    completed.custom = json!({"note": "x".repeat(40)});
    let mut stored = pending.clone();
    stored.custom["cart"] = json!("y".repeat(40));

    for merge in [merge_concurrent_within, merge_rotating_within] {
        let merged = merge(&pending, &completed, &stored, CustomLimits::cap(80));
        assert!(merged.custom_lost);
        assert_eq!(merged.data.custom, json!({"cart": "y".repeat(40)}));
        assert_eq!(merged.data.auth_state, completed.auth_state);
    }
}
