//! A request proof verified under the key it carries cannot stand in for a
//! verified one.
//!
//! `ParsedKeyProof::verify_request_carried` shows only that the sender holds
//! the key the proof carries, so it answers a `CarriedKeyProof`, which
//! becomes a `VerifiedRequestProof` only through a method that takes the
//! key, or its thumbprint, expected for the device. A `compile_fail` doctest
//! passes on any compile error, and on this toolchain does not check the
//! error code it names; this case holds the compiler to the mismatched type
//! that is the guarantee, by its recorded text (`tests/ui/*.stderr`).

#![cfg(feature = "key-proof")]

#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_proof_under_its_carried_key_is_not_a_verified_request_proof() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/carried_key_proof_as_verified.rs");
}
