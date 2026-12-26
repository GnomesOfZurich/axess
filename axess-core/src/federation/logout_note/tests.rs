//! Which logout names which login, and what the notes keep.

use super::*;

const ISS: &str = "https://idp.example.org";

fn at(seconds: i64) -> Timestamp {
    axess_clock::testing::MockClock::reference_time()
        .checked_add(SignedDuration::seconds(seconds))
        .expect("in range")
}

/// A tenant's provider ends that tenant's logins alone, a global one every
/// login, and no issuer another's.
#[test]
fn a_logout_names_the_logins_its_provider_may_end() {
    let acme = axess_identity::testing::tenant("acme");
    let beta = axess_identity::testing::tenant("beta");
    let names = |scope: Option<&TenantId>, issuer: &str, tenant: Option<&TenantId>| {
        let mut notes = Notes::default();
        notes.note(&keys_of_logout(ISS, None, Some("sub"), scope), at(1));
        notes.any_after(&keys_of_login(issuer, None, "sub", tenant), at(0))
    };
    assert!(names(None, ISS, None));
    assert!(names(None, ISS, Some(&acme)));
    assert!(names(Some(&acme), ISS, Some(&acme)));
    assert!(!names(Some(&acme), ISS, Some(&beta)));
    assert!(!names(Some(&acme), ISS, None), "a global provider's login");
    assert!(!names(None, "https://other.example.org", None));
}

/// The parts of a name do not run together.
#[test]
fn a_name_split_otherwise_is_another_name() {
    let one = keys_of_logout("ab", Some("c"), None, None);
    let other = keys_of_logout("a", Some("bc"), None, None);
    assert_ne!(one, other);
    let subject = keys_of_logout("ab", None, Some("c"), None);
    assert_ne!(one, subject, "a sid is no subject");
}

/// Only a logout later than the callback counts, and the later of two stays.
#[test]
fn the_latest_logout_is_compared() {
    let keys = keys_of_logout(ISS, Some("s"), None, None);
    let mut notes = Notes::default();
    notes.note(&keys, at(10));
    notes.note(&keys, at(5));
    assert_eq!(notes.len(), 1);
    assert!(notes.any_after(&keys, at(9)));
    assert!(!notes.any_after(&keys, at(10)));
}

/// The notes past their retention go as new ones come.
#[test]
fn a_note_is_kept_for_an_hour() {
    let first = keys_of_logout(ISS, Some("first"), Some("sub"), None);
    let mut notes = Notes::default();
    notes.note(&first, at(0));
    notes.note(&keys_of_logout(ISS, Some("second"), None, None), at(3600));
    assert_eq!(notes.len(), 3);
    notes.note(&keys_of_logout(ISS, Some("third"), None, None), at(3601));
    assert_eq!(notes.len(), 2);
    assert!(!notes.any_after(&first, at(-1)));
}
