//! A `SidStore` cannot leave `look_up`, `note_logout` or
//! `logout_noted_after` out.
//!
//! No answer is right for every store. `look_up` asked of `get` cannot tell
//! a `sid` on record for another tenant from one that maps to nothing. A
//! note that is not taken, or never found, lets a login complete that its
//! provider has logged out. A store that wraps another (metrics, a retry)
//! and inherited such answers would give them in place of the store it
//! wraps, and nothing would say so.
//!
//! The case holds the compiler to the one error that is the guarantee: a
//! store that implements every other method and is refused for the missing
//! three, by its recorded text (`tests/ui/*.stderr`).

#[cfg(feature = "oauth")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_store_that_leaves_the_logout_methods_out_does_not_compile() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/sid_store_without_the_logout_methods.rs");
}
