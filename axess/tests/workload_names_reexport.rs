//! An application that resolves workload tokens names the trust domain, the
//! issuer, the resolver trait and the extractor through the facade alone.
#![cfg(feature = "jwt-svid")]

use axess::workload::{AuthWorkloadPrincipal, Issuer, PrincipalResolver, TrustDomain};

/// Whether `T` can be the credential resolver of a handler.
fn resolves<T: PrincipalResolver>() -> bool {
    std::mem::size_of::<T>() > 0
}

#[test]
fn the_workload_names_of_the_book_are_named_by_the_facade() {
    assert!(TrustDomain::new("prod.example.com").is_ok());
    assert!(Issuer::custom("kubernetes").is_ok());
    assert!(std::mem::size_of::<AuthWorkloadPrincipal>() > 0);
    assert!(resolves::<axess::jwt::svid::JwtSvidResolver>());
}
