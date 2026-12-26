//! Every type in the signatures of `OAuthProvider` is named by the facade, so
//! an application can implement the trait without an internal crate.
#![cfg(feature = "oauth")]

use axess::federation::oauth::{
    ClientCredentialsToken, DeviceAuthResponse, DeviceTokenOutcome, JarmResponse, OAuthError,
    OAuthProvider, RefreshOutcome,
};

/// The answer of a provider method, as the trait hands it to its caller.
fn answered<T>(answer: Result<T, OAuthError>) -> bool {
    answer.is_ok()
}

#[test]
fn the_answers_of_a_provider_are_named_by_the_facade() {
    let refused = || OAuthError::Config("not offered".into());
    assert!(!answered::<RefreshOutcome>(Err(refused())));
    assert!(!answered::<ClientCredentialsToken>(Err(refused())));
    assert!(!answered::<DeviceAuthResponse>(Err(refused())));
    assert!(!answered::<DeviceTokenOutcome>(Err(refused())));
    assert!(!answered::<JarmResponse>(Err(refused())));
    let none: Option<Box<dyn OAuthProvider>> = None;
    assert!(none.is_none());
}
