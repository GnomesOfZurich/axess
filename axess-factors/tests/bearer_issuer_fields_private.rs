//! An issuer reaches the bearer configuration only through the calls that
//! warn about one with no audience pin.
//!
//! `BearerIssuerConfig`'s audience and `BearerConfig`'s issuer list are
//! private, so an issuer cannot be switched to any audience by a struct
//! literal or a field assignment, and cannot be pushed onto the list past
//! `BearerConfig::new`, `with_issuer` and `push_issuer`. These cases hold the
//! compiler to the private-field errors by their recorded text
//! (`tests/ui/*.stderr`).

#![cfg(feature = "bearer")]

#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn an_issuer_is_added_and_widened_only_through_the_warning_calls() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/bearer_issuer_audience_literal.rs");
    cases.compile_fail("tests/ui/bearer_issuer_audience_assigned.rs");
    cases.compile_fail("tests/ui/bearer_config_issuers_pushed.rs");
}
