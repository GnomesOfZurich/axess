//! A handler that asks who is calling names the extractors, the principal
//! they answer and the refusal through the facade alone, whatever features
//! are on.

use axess::principal::{
    AuthHumanPrincipal, AuthPrincipal, AuthWorkloadPrincipal, HumanPrincipal, IdentityError,
    Principal, PrincipalRejection, PrincipalResolver, SessionResolver, WorkloadPrincipal,
};

/// What a handler names its caller by.
fn caller(principal: AuthPrincipal) -> String {
    match principal.into_inner() {
        Principal::Human(HumanPrincipal { user_id, .. }) => user_id.to_string(),
        Principal::Workload(WorkloadPrincipal { workload_id, .. }) => workload_id.to_string(),
    }
}

/// Whether `T` answers who a request's caller is.
fn resolves<T: PrincipalResolver>() -> bool {
    std::mem::size_of::<T>() > 0
}

#[test]
fn the_principals_of_the_book_are_named_by_the_facade() {
    let named: Option<fn(AuthPrincipal) -> String> = Some(caller);
    assert!(named.is_some());
    assert!(resolves::<SessionResolver>());
    assert!(std::mem::size_of::<AuthHumanPrincipal>() > 0);
    assert!(std::mem::size_of::<AuthWorkloadPrincipal>() > 0);
    let refused = PrincipalRejection::Identity(IdentityError::NotAuthenticated);
    assert!(matches!(refused, PrincipalRejection::Identity(_)));
}

/// The Cedar entity of a principal, for a policy the application asks itself.
#[cfg(feature = "authz")]
#[test]
fn the_cedar_bridge_is_named_by_the_facade() {
    use axess::principal::{HUMAN_ENTITY_TYPE, ToCedarEntity, WORKLOAD_ENTITY_TYPE};

    fn bridged<T: ToCedarEntity>() -> bool {
        std::mem::size_of::<T>() > 0
    }
    assert!(bridged::<Principal>());
    assert_ne!(HUMAN_ENTITY_TYPE, WORKLOAD_ENTITY_TYPE);
}
