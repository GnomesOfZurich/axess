use super::*;
use crate::authn::assurance::FactorAssurance;
use crate::authn::factor::{FactorKind, FactorStep, FederatedProvider};
use crate::authn::ids::testing::{device, tenant, user};
use crate::authn::types::{EntityState, StatusCause, StatusDetail, User};
use crate::session::data::workflow::{PendingPassword, PendingSignup};
use crate::session::data::{
    AuthFlow, AuthState, EndingClaim, Impersonation, LoginClaim, SessionData, WorkflowKind,
    WorkflowState,
};
use crate::session::id::{SessionId, SessionKey};
use axess_clock::{Timestamp, Until};
use serde_json::json;
use std::sync::Arc;

/// The length up to which a name the application chooses is counted: a
/// method's, a federated provider's tag, a trust anchor's, a workflow's.
/// The library refuses a longer login identifier or display name at signup.
const NAME: usize = 256;

/// How many distinct factors a session is counted to hold in each of its
/// lists: those a method still offers, those completed, those proved.
const FACTORS: usize = 16;

/// What sealing adds to a row: the marker, the salt and the tag.
const SEAL: usize = 4 + 16 + 16;

/// The defaults of the layer and of the stores.
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
const CAP: usize = 64 * 1024;
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
const ROW: usize = crate::session::storage::session_codec::DEFAULT_MAX_PAYLOAD_BYTES;

/// The instant with the longest text: nine digits of a second, and a year
/// of six digits and a sign.
fn at() -> Timestamp {
    Timestamp::MAX
}

fn name(n: usize) -> String {
    format!("{n:x<NAME$}")
}

/// `FACTORS` distinct factors: every kind there is, and providers of the
/// application's own with names of the full length.
fn factors() -> Vec<FactorKind> {
    let mut kinds = vec![
        FactorKind::Password,
        FactorKind::Totp,
        FactorKind::Hotp,
        FactorKind::EmailOtp,
        FactorKind::Fido2,
        FactorKind::LdapBind,
        FactorKind::RecoveryCode,
        FactorKind::Federated(FederatedProvider::Github),
        FactorKind::Federated(FederatedProvider::Google),
        FactorKind::Federated(FederatedProvider::Microsoft),
    ];
    for n in kinds.len()..FACTORS {
        kinds.push(FactorKind::Federated(FederatedProvider::Custom(name(n))));
    }
    kinds
}

/// Every factor completed, and one of them again in the step-up that is
/// under way or was just passed: a step-up drops the earlier entry only
/// when the next one begins.
fn completed() -> Vec<(FactorKind, Timestamp)> {
    let kinds = factors();
    let again = kinds.last().cloned();
    kinds.into_iter().chain(again).map(|k| (k, at())).collect()
}

fn assurance() -> Vec<FactorAssurance> {
    factors()
        .into_iter()
        .map(|kind| match kind {
            // The one factor with a trust anchor, its flags the longest.
            FactorKind::Fido2 => {
                FactorAssurance::fido2(true, false, false, Some(Arc::from(name(0))), at())
            }
            kind => FactorAssurance::for_kind(kind, at()),
        })
        .collect()
}

fn impersonator() -> Option<Impersonation> {
    Some(Impersonation {
        admin: user("admin"),
        since: at(),
    })
}

/// Every state a session can be in, each with every field at its longest,
/// and `groups` where a state holds a directory's groups.
fn states(groups: Option<&Vec<String>>) -> Vec<AuthState> {
    let (user_id, tenant_id) = (user("u"), tenant("t"));
    vec![
        AuthState::Guest,
        AuthState::Identifying { user_id, tenant_id },
        AuthState::Authenticating {
            user_id,
            tenant_id,
            method_name: Arc::from(name(0)),
            remaining: factors().into_iter().map(FactorStep::Required).collect(),
            completed: completed(),
            attempt_count: u32::MAX,
            last_attempt: Some(at()),
            ldap_groups: groups.cloned(),
            impersonator: impersonator(),
            assurance: assurance(),
            flow: AuthFlow::StepUp { signed_in_at: at() },
        },
        AuthState::Authenticated {
            user_id,
            tenant_id,
            authn_time: at(),
            signed_in_at: at(),
            factors_completed: completed(),
            impersonator: impersonator(),
            ldap_groups: groups.cloned(),
            assurance: assurance(),
        },
        AuthState::PendingWorkflow {
            user_id,
            tenant_id,
            workflow: workflow(),
        },
    ]
}

/// A signup that waits for its verification, under a name of the
/// application's own.
fn workflow() -> WorkflowState {
    let mut workflow = WorkflowState::new(WorkflowKind::Custom(Arc::from(name(0))), 0, at())
        .with_verification("f".repeat(64), Until::At(at()));
    (workflow.current_step, workflow.total_steps) = (u32::MAX, u32::MAX);
    let status = EntityState::Terminated(StatusDetail {
        cause: StatusCause::Administrative,
        reason: Arc::from(name(0)),
        since: at(),
        until: Some(Until::At(at())),
    });
    workflow.signup = Some(PendingSignup {
        user: User {
            id: user("new"),
            tenant_id: tenant("t"),
            identifier: Arc::from(name(0)),
            display_name: Arc::from(name(0)),
            status,
            webauthn_id: Some(uuid::Uuid::max()),
            created_by: user("new"),
            created_at: at(),
            updated_by: user("new"),
            updated_at: at(),
        },
        password: Some(PendingPassword {
            // Twice the length of an Argon2id hash at any cost.
            hash: axess_factors::ZeroizedString::from(name(0)),
            rules: axess_factors::PasswordRules::default(),
        }),
    });
    workflow
}

/// `auth_state` in a session with every other field of the row filled, but
/// no custom data.
fn full(auth_state: AuthState) -> SessionData {
    SessionData {
        auth_state,
        fingerprint: Some("f".repeat(64)),
        device_id: Some(device("d")),
        key_binding: Some(crate::device_key::SessionKeyBinding {
            owner: user("u"),
            tenant_id: tenant("t"),
            device_id: device("d"),
            thumbprint: crate::device_key::KeyThumbprint::from_bytes([0xff; 32]),
            bound_at: at(),
        }),
        revision: u64::MAX,
        touched_at: Some(at()),
        ending: Some(EndingClaim {
            since: at(),
            // The reason with the longest name.
            reason: crate::session::layer::SessionEndReason::RevokedDuringRotation,
            first_claimed: Some(at()),
            recorded: true,
        }),
        ..SessionData::default()
    }
}

/// A guest that holds `custom`.
fn bag(custom: Value) -> SessionData {
    SessionData {
        custom,
        ..SessionData::default()
    }
}

/// Custom data beside which the records the library keeps take the most room:
/// a login's claim, and the tenant provider with a name of the full length.
/// With them the bag has more than fifteen keys, whose number takes two bytes
/// more to write.
fn beside_the_kept_records() -> Value {
    let mut session = bag(('a'..='o').map(|key| (key.to_string(), json!(1))).collect());
    let by = SessionKey::of(&SessionId::new(&crate::testing::MockRng::new(1)));
    LoginClaim::new(at(), by).put_on(&mut session);
    #[cfg(feature = "oauth")]
    {
        session.custom[axess_factors::oauth::keys::LOGIN_TENANT] =
            json!({ "provider": name(0), "tenant": tenant("t").to_string() });
    }
    session.custom
}

/// The longest sealed row of a session, less the custom data as the limits
/// measure it.
fn longest_row(groups: Option<&Vec<String>>) -> usize {
    let custom = beside_the_kept_records();
    let own = stored_byte_len(&Own::of(&custom));
    let rows = states(groups).into_iter().map(|state| {
        let row = SessionData {
            custom: custom.clone(),
            ..full(state)
        };
        rmp_serde::to_vec_named(&row)
            .expect("a session encodes")
            .len()
    });
    SEAL + rows.max().expect("there are states") - own
}

/// The number the assembly holds a store's row to is the length of the
/// longest row, to the byte. A field added to the session, or one that
/// takes more room, fails this until the number is counted again.
#[test]
fn the_most_the_library_puts_into_a_row_is_counted() {
    assert_eq!(longest_row(None), LIBRARY_ROW_BYTES);
}

/// The groups of a directory add to a row what is counted for them, at every
/// size of header, in a login under way as in a session.
#[test]
fn groups_add_what_is_counted_for_them() {
    for (count, of) in [
        (0, 0),
        (1, 31),
        (1, 32),
        (15, 255),
        (16, 256),
        (65_535, 1),
        (65_536, 1),
        (2, 65_535),
        (2, 65_536),
    ] {
        let groups = vec!["g".repeat(of); count];
        let row = longest_row(Some(&groups));
        assert_eq!(
            row,
            LIBRARY_ROW_BYTES + groups_bytes(&groups),
            "{count} of {of}"
        );
    }
}

/// What a session's groups take in the row is taken from the room its
/// custom data has, to the byte.
#[test]
fn a_session_with_groups_has_less_room() {
    let limits = CustomLimits::within_row(0, Some(LIBRARY_ROW_BYTES + 1_000)).expect("fits");
    let groups = vec!["g".repeat(100); 5];
    let taken = groups_bytes(&groups);
    for state in states(Some(&groups)) {
        let holds_groups = matches!(
            state,
            AuthState::Authenticating { .. } | AuthState::Authenticated { .. }
        );
        let left = 1_000 - if holds_groups { taken } else { 0 };
        // A byte for the bag, two for the key, three for the string's header.
        let holding = |bytes: usize| SessionData {
            custom: json!({"k": "x".repeat(bytes - 6)}),
            ..full(state.clone())
        };
        assert_eq!(limits.refusal(&holding(left)), None);
        let past = limits.refusal(&holding(left + 1)).expect("a byte over");
        assert_eq!((past.size, past.max), (left + 1, left));
    }
}

/// Groups are taken while the row holds them beside all the custom data the
/// session may come to hold: the cap, or what it holds already when that
/// takes more.
#[test]
fn groups_past_the_room_the_cap_leaves_are_refused() {
    let groups = vec!["g".repeat(100); 5];
    let taken = groups_bytes(&groups);
    let row = |spare: usize| Some(LIBRARY_ROW_BYTES + 1_000 + spare);
    let empty = SessionData::default();
    let fits = CustomLimits::within_row(1_000, row(taken)).expect("fits");
    assert_eq!(fits.refuses_groups(&empty, &groups), None);
    let short = CustomLimits::within_row(1_000, row(taken - 1)).expect("fits");
    let past = short.refuses_groups(&empty, &groups).expect("a byte over");
    assert_eq!((past.size, past.max), (taken, taken - 1));

    // 200 fractions: 1,000 bytes of JSON at most, 1,806 stored.
    let dense = bag(json!({"k": vec![1.5; 200]}));
    assert!(fits.refuses_groups(&dense, &groups).is_some());
    assert_eq!(CustomLimits::cap(1).refuses_groups(&dense, &groups), None);
}

/// Sealing adds what the count says it does.
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
#[test]
fn sealing_adds_what_is_counted_for_it() {
    use crate::session::crypto::SessionCrypto;
    use crate::session::storage::session_codec::SessionCodec;
    let key = crate::session::id::SessionKey::from_bytes([7; 32]);
    let row = full(AuthState::Guest);
    let plain = SessionCodec::plaintext().encode_bytes(&key, &row).unwrap();
    let sealed = SessionCodec::encrypted(SessionCrypto::new(crate::testing::test_key(8)))
        .encode_bytes(&key, &row)
        .unwrap();
    assert_eq!(sealed.len() - plain.len(), SEAL);
}

/// Under the defaults, custom data at the cap fits in the row whatever its
/// shape: a list of fractions is the densest.
#[cfg(any(
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
#[test]
fn the_default_row_holds_the_default_cap_in_every_shape() {
    let limits = CustomLimits::within_row(CAP, Some(ROW)).expect("the defaults agree");
    let shapes = [
        json!({"k": "x".repeat(CAP - 8)}),
        json!({"k": vec![1.5; (CAP - 8) / 4]}),
        json!({"k": vec![-1; (CAP - 8) / 3]}),
        json!({"k": vec![json!([]); (CAP - 8) / 3]}),
        json!({"k": vec!["x".repeat(300); (CAP - 8) / 303]}),
    ];
    for shape in shapes {
        assert!(super::super::json_byte_len(&shape) <= CAP);
        let row = bag(shape);
        assert_eq!(limits.refusal(&row), None);
        let encoded = rmp_serde::to_vec_named(&row).expect("encodes").len();
        assert!(encoded + LIBRARY_ROW_BYTES <= ROW, "{encoded}");
    }
}

/// A cap that fits to the byte is taken and one byte more is refused, with
/// the cap, the library's part and the store's row in the message.
#[test]
fn a_cap_the_row_cannot_hold_is_refused_with_the_numbers() {
    let row = LIBRARY_ROW_BYTES + 1_000;
    let limits = CustomLimits::within_row(1_000, Some(row)).expect("fits to the byte");
    assert_eq!(limits.room, Some(1_000));
    let refusal = CustomLimits::within_row(1_001, Some(row)).expect_err("one byte over");
    for number in [1_001, LIBRARY_ROW_BYTES, row + 1, row] {
        assert!(
            refusal.contains(&format!("{number} bytes")),
            "{number} is not in {refusal:?}"
        );
    }
    assert!(CustomLimits::within_row(usize::MAX, Some(row)).is_err());
    assert_eq!(
        CustomLimits::within_row(usize::MAX, None),
        Ok(CustomLimits::cap(usize::MAX)),
        "a store that states no limit takes any cap"
    );
}

/// With no cap of its own the custom data is held to the store's row; a row
/// too short for the library alone is refused.
#[test]
fn without_a_cap_the_row_is_the_limit() {
    let limits = CustomLimits::within_row(0, Some(LIBRARY_ROW_BYTES + 100)).expect("fits");
    // One byte for the bag, two for the key, two for the string's length.
    assert_eq!(limits.refusal(&bag(json!({"k": "x".repeat(95)}))), None);
    let past = limits.refusal(&bag(json!({"k": "x".repeat(96)})));
    assert_eq!(
        past,
        Some(Refusal {
            measure: "stored bytes",
            size: 101,
            max: 100
        })
    );
    assert!(CustomLimits::within_row(0, Some(LIBRARY_ROW_BYTES - 1)).is_err());
}

/// Data within the cap as JSON is refused when its stored form is longer
/// than the room: the two are measured apart.
#[test]
fn a_dense_bag_is_measured_as_it_is_stored() {
    let limits = CustomLimits::within_row(1_000, Some(LIBRARY_ROW_BYTES + 1_000)).expect("fits");
    assert_eq!(limits.refusal(&bag(json!({"k": "x".repeat(900)}))), None);
    let dense = json!({"k": vec![1.5; 200]});
    assert!(super::super::json_byte_len(&dense) < 1_000);
    let past = limits.refusal(&bag(dense)).expect("1,806 bytes stored");
    assert_eq!((past.measure, past.size), ("stored bytes", 1_806));
}

fn nested(levels: usize) -> Value {
    (1..levels).fold(json!([]), |inner, _| json!([inner]))
}

/// Custom data nested as deep as is accepted reads back from its row, and
/// one level more, which is refused, would not.
#[test]
fn data_nested_deeper_than_a_row_is_read_is_refused() {
    let check = || {
        // The bag is a level itself.
        for (levels, holds) in [(MAX_CUSTOM_DEPTH - 1, true), (MAX_CUSTOM_DEPTH, false)] {
            let row = bag(json!({"k": nested(levels)}));
            let limits = CustomLimits::cap(0);
            assert_eq!(limits.refusal(&row).is_none(), holds, "{levels}");
            let encoded = rmp_serde::to_vec_named(&row).expect("a row of any depth is written");
            let read = rmp_serde::from_slice::<SessionData>(&encoded);
            assert_eq!(read.is_ok(), holds, "{levels}");
        }
    };
    // The reader of an unoptimised build takes more than a test's stack.
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(check)
        .expect("a thread")
        .join()
        .expect("the check holds");
}

/// Data nested without end is refused by its first levels, not walked.
#[test]
fn the_depth_is_not_looked_for_past_the_limit() {
    assert_eq!(depth_within(&json!(1), 3), 0);
    assert_eq!(depth_within(&json!({"k": 1}), 3), 1);
    assert_eq!(depth_within(&json!({"a": 1, "k": [[]]}), 3), 3);
    assert_eq!(depth_within(&json!({"k": nested(40)}), 3), 3);
}

/// Clearing is for data past the cap alone, and says whether it did it.
#[test]
fn only_data_past_the_cap_is_cleared() {
    let limits = CustomLimits::cap(20);
    let mut at_cap = json!({"k": "x".repeat(12)});
    assert!(!limits.clear_past_cap(&mut at_cap));
    assert!(!at_cap.is_null());
    let mut past = json!({"k": "x".repeat(13)});
    assert!(limits.clear_past_cap(&mut past));
    assert!(past.is_null());
    assert!(!limits.clear_past_cap(&mut past), "nothing left to clear");
    let mut any = json!({"k": "x".repeat(13)});
    assert!(!CustomLimits::cap(0).clear_past_cap(&mut any));
}

/// The bound a build without a MessagePack encoder counts with holds for
/// every kind of value in a bag, alone and by the hundred thousand, and is not so
/// wide that the default cap would not fit the default row.
#[test]
fn no_value_is_stored_longer_than_the_bound_says() {
    let kinds = [
        json!(null),
        json!(true),
        json!(0),
        json!(1.5),
        json!(-1),
        json!(-129),
        json!(128),
        json!(65_536),
        json!(u64::MAX),
        json!(i64::MIN),
        json!(""),
        json!("a"),
        json!("x".repeat(32)),
        json!("x".repeat(70_000)),
        json!([]),
        json!({}),
        json!({"": 1.5}),
        json!([[1.5]]),
    ];
    for kind in kinds {
        let alone = json!({"": kind});
        assert!(
            stored_byte_len(&alone) <= most_stored_bytes(&alone),
            "{kind}"
        );
        for count in [1, 2, 15, 16, 65_535, 65_536, 100_000] {
            if count > 16 && super::super::json_byte_len(&kind) > 1_000 {
                continue;
            }
            let bag = json!({"k": vec![kind.clone(); count]});
            let stored = stored_byte_len(&bag);
            assert!(stored <= most_stored_bytes(&bag), "{count} of {kind}");
        }
    }
    const { assert!(64 * 1024 * 5 / 2 + LIBRARY_ROW_BYTES <= 256 * 1024) };
}

/// What a value would make of the bag is what it makes of it: the measure
/// before the edit is the one after it, whether the key is new or replaces
/// one, in a bag of any shape.
#[test]
fn a_value_is_measured_before_it_is_set_as_after() {
    let bags = [
        json!(null),
        json!([1]),
        json!({}),
        json!({"k": "x".repeat(70), "other": 1}),
        json!({"axess.oauth.login_tenant": {"provider": "sso"}, "other": [[1.5]]}),
    ];
    let row = LIBRARY_ROW_BYTES + 60;
    let limits = [
        CustomLimits::cap(64),
        CustomLimits::within_row(0, Some(row)).unwrap(),
    ];
    for before in bags {
        for value in [json!(1), json!("y".repeat(60)), nested(MAX_CUSTOM_DEPTH)] {
            let mut after = before.clone();
            if !after.is_object() {
                after = json!({});
            }
            after["k"] = value.clone();
            for limits in limits {
                assert_eq!(
                    limits.refusal_with(&bag(before.clone()), "k", &value),
                    limits.refusal(&bag(after.clone())),
                );
            }
        }
    }
}

/// What the defaults leave an LDAP bind's groups beside a full cap of custom
/// data, the figure the LDAP chapter and the migration page name: the row of
/// the shipped stores less the library's share and the cap.
#[cfg(all(
    feature = "oauth",
    any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey"
    )
))]
#[test]
fn the_defaults_leave_the_groups_186_926_bytes() {
    let limits = CustomLimits::within_row(CAP, Some(ROW)).expect("the defaults agree");
    let too_many = [String::from_utf8(vec![b'g'; ROW]).expect("ascii")];
    let refusal = limits
        .refuses_groups(&SessionData::default(), &too_many)
        .expect("refused");
    assert_eq!(refusal.max, 186_926);
    assert_eq!(refusal.max, ROW - LIBRARY_ROW_BYTES - CAP);
}
