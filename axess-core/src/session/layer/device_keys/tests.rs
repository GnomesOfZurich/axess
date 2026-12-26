//! The two questions the bind after the handler asks: whose device the proven
//! key is, before the row is claimed, and whether the session is still the
//! one the answer was for, after the claim.

use super::*;
use crate::authn::ids::testing::{device, tenant, user};
use crate::session::data::Impersonation;
use axess_clock::testing::MockClock;

fn proven() -> ProvenKey {
    ProvenKey {
        tenant: tenant("t"),
        device: device("d"),
        thumbprint: KeyThumbprint::from_bytes([5; 32]),
    }
}

/// `who` signed in to `at`, impersonated by `admin` or by nobody.
fn signed_in(who: UserId, at: TenantId, admin: Option<UserId>) -> SessionData {
    let now = MockClock::reference_time();
    SessionData {
        auth_state: AuthState::Authenticated {
            user_id: who,
            tenant_id: at,
            authn_time: now,
            signed_in_at: now,
            factors_completed: Vec::new(),
            impersonator: admin.map(|admin| Impersonation { admin, since: now }),
            ldap_groups: None,
            assurance: Vec::new(),
        },
        ..SessionData::default()
    }
}

#[test]
fn a_proven_key_names_its_own_tenant_and_device_only() {
    assert!(names(&proven(), &tenant("t"), &device("d")));
    assert!(!names(&proven(), &tenant("other"), &device("d")));
    assert!(!names(&proven(), &tenant("t"), &device("other")));
}

/// A handler's own task may change the session while the store is asked.
/// Another person, another tenant, an impersonation begun or ended, and a
/// binding made meanwhile each leave the session alone.
#[test]
fn a_session_that_changed_during_the_claim_awaits_no_binding() {
    let (ann, admin, home) = (user("ann"), user("admin"), tenant("t"));
    let awaits =
        |data: &SessionData, by: Option<&UserId>| still_awaits_binding(data, &ann, by, &home);
    let own = signed_in(ann, home, None);
    let impersonated = signed_in(ann, home, Some(admin));
    assert!(awaits(&own, None));
    assert!(awaits(&impersonated, Some(&admin)));

    assert!(!awaits(&SessionData::default(), None), "a guest");
    assert!(!awaits(&signed_in(user("bob"), home, None), None));
    assert!(!awaits(&signed_in(ann, tenant("other"), None), None));
    assert!(!awaits(&impersonated, None));
    assert!(!awaits(&own, Some(&admin)));

    let proven = proven();
    let bound = |owner: UserId| SessionData {
        key_binding: Some(SessionKeyBinding {
            owner,
            tenant_id: proven.tenant,
            device_id: proven.device,
            thumbprint: proven.thumbprint,
            bound_at: MockClock::reference_time(),
        }),
        ..signed_in(ann, home, None)
    };
    assert!(!awaits(&bound(ann), None));
    assert!(awaits(&bound(user("bob")), None), "not in force for ann");
}
