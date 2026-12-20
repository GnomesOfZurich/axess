//! The record of the Argon2 parameters each password operation ran under:
//! a hash notes the cost it ran, a verification the cost its stored hash
//! carries, taking the record empties it, and nothing is noted while no
//! recording is armed.

use super::*;

const SALT: [u8; PASSWORD_SALT_LEN] = [7; PASSWORD_SALT_LEN];

/// The pinned parameters as the record writes them.
const PINNED: recording::Parameters = (ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST);

#[test]
fn a_hash_is_recorded_under_the_cost_it_ran_and_taking_empties_the_record() {
    let recording = recording::start();

    let _ = hash_password_with_salt("correct horse", &SALT);

    assert_eq!(recording.take(), vec![PINNED]);
    assert!(recording.take().is_empty());
}

#[test]
fn a_verification_is_recorded_under_the_cost_its_hash_carries() {
    let hash = hash_password_with_salt("correct horse", &SALT);
    let recording = recording::start();

    verify_password("correct horse", &hash).expect("the password matches");

    assert_eq!(recording.take(), vec![PINNED]);
}

#[test]
fn a_verification_against_a_hash_that_does_not_parse_is_recorded_as_zeroes() {
    let recording = recording::start();

    assert_eq!(
        verify_password("correct horse", "not a hash"),
        Err(PasswordVerifyError::Malformed)
    );

    assert_eq!(recording.take(), vec![(0, 0, 0)]);
}

/// A build with the feature on that never measures keeps nothing: an
/// operation that runs while no recording is armed leaves no entry.
#[test]
fn nothing_is_recorded_while_no_recording_is_armed() {
    let hash = hash_password_with_salt("correct horse", &SALT);
    verify_password("correct horse", &hash).expect("the password matches");

    let recording = recording::start();
    assert_eq!(recording.take(), Vec::new());
}

/// A recording ends with its guard: what it noted is gone, and an operation
/// after the guard is dropped is not noted for the next recording.
#[test]
fn dropping_the_guard_clears_and_disarms_the_record() {
    let recording = recording::start();
    let _ = hash_password_with_salt("correct horse", &SALT);
    drop(recording);
    let _ = hash_password_with_salt("correct horse", &SALT);

    let recording = recording::start();
    assert_eq!(recording.take(), Vec::new());
}
