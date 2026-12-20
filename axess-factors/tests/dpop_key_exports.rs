//! A `DpopKey` exports only in the form that names its curve.
//!
//! `DpopKey::to_bytes` writes one byte for the curve and then the scalar, so
//! a key on either curve stores and reads back. There is no export of a bare
//! 32-byte scalar: a P-384 key has none, and a method that answered one for
//! a P-256 key would have to panic, or lie, for a P-384 key. This case holds
//! the compiler to the missing method by its recorded text
//! (`tests/ui/*.stderr`).

#![cfg(feature = "oauth")]

#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_dpop_key_has_no_export_of_a_bare_scalar() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/dpop_key_seed_export.rs");
}
