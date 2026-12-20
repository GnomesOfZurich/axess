//! A `TenantOAuthProviders` cannot leave `provider_with_kind` out.
//!
//! The audit rows of a refresh, a revocation or a UserInfo call, and the
//! rows and the session of a login, name the kind of the provider the call
//! reached. That kind must come from the read that found the provider: read
//! apart, a change of the tenant's configuration between the two reads has
//! a row or a session name a kind the provider it reached was not
//! configured with. Were `provider_with_kind` a provided method, its body
//! could only ask `provider`, then `provider_kind`, and a source that left
//! it out would compile into one with that window.
//!
//! The case holds the compiler to the one error that is the guarantee: a
//! source that implements every other method and is refused for the
//! missing one, by its recorded text (`tests/ui/*.stderr`).

#[cfg(feature = "oauth")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_source_that_leaves_provider_with_kind_out_does_not_compile() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/tenant_oauth_source_without_provider_with_kind.rs");
}
