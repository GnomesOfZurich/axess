//! A passwordless login is refused for a user none of whose methods begins
//! with a passkey. Registering a passkey for such a user succeeds and says so
//! in the log, once and without the user's name.

use axess_core::testing::fixtures as common;

use std::sync::atomic::Ordering;

use super::fixture::*;
use axess_core::authn::factor::{FactorKind, FactorStep};
use axess_core::authn::store::{AuthMethod, FactorStore};
use axess_factors::fido2::{Fido2Ceremony, SecurityKeyVerification};
use axess_testing::mock_tracing::{CapturedEvent, TracingCapture};
use common::{session_for, test_user};

const NO_METHOD: &str = "none of the user's methods begins with a passkey";
const UNREAD: &str = "whether one of the user's methods begins with it is not known";

/// Register a credential for Alice under `ceremony`, with `steps` as her one
/// login method; the warnings the registration wrote.
async fn warnings_of(
    f: &Fixture,
    ceremony: &Fido2Ceremony,
    steps: Option<Vec<FactorStep>>,
) -> Vec<CapturedEvent> {
    if let Some(steps) = steps {
        f.factors
            .inner
            .save_method(
                &f.scope,
                AuthMethod {
                    name: "login".into(),
                    steps,
                    scope: f.scope.clone(),
                },
            )
            .await
            .unwrap();
    }
    let user = test_user("u1", "alice");
    let session = session_for(&user).await;
    let capture = TracingCapture::install();
    f.service
        .begin_fido2_registration_with(&user, &session, ceremony)
        .await
        .unwrap();
    f.service
        .finish_fido2_registration(&user, &dummy_response(), "laptop", &session)
        .await
        .unwrap();
    assert_eq!(stored_count(f).await, 2, "the credential is stored");
    capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::WARN)
        .collect()
}

/// The warning says `text` and carries Alice's id, which an operator looks
/// up, and not her name.
fn assert_names_the_id_alone(warning: &CapturedEvent, text: &str) {
    let line = &warning.message;
    let id = format!("user_id={}", test_user("u1", "alice").id);
    assert!(line.contains(text), "{line}");
    assert!(line.contains(&id), "{line}");
    assert!(!line.to_lowercase().contains("alice"), "{line}");
}

fn required(kinds: &[FactorKind]) -> Option<Vec<FactorStep>> {
    Some(kinds.iter().cloned().map(FactorStep::Required).collect())
}

#[tokio::test]
async fn a_passkey_no_method_begins_with_is_warned_of_once_without_a_name() {
    use FactorKind::{Fido2, Password};
    for steps in [None, required(&[Password]), required(&[Password, Fido2])] {
        let said = format!("{steps:?}");
        let warnings = warnings_of(&fixture(), &Fido2Ceremony::Passkey, steps).await;
        assert_eq!(warnings.len(), 1, "{said}: {warnings:?}");
        assert_names_the_id_alone(&warnings[0], NO_METHOD);
    }
}

#[tokio::test]
async fn a_passkey_a_method_begins_with_is_not_warned_of() {
    use FactorKind::{Fido2, Password, Totp};
    for steps in [
        required(&[Fido2]),
        required(&[Fido2, Totp]),
        Some(vec![FactorStep::AnyOf(vec![Password, Fido2])]),
    ] {
        let said = format!("{steps:?}");
        let warnings = warnings_of(&fixture(), &Fido2Ceremony::Passkey, steps).await;
        assert!(warnings.is_empty(), "{said}: {warnings:?}");
    }
}

/// A security key is not discoverable, so no method would let it sign in
/// alone, and the warning's advice would be wrong.
#[tokio::test]
async fn a_security_key_is_not_warned_of() {
    let ceremony = Fido2Ceremony::SecurityKey(SecurityKeyVerification::Preferred);
    let steps = required(&[FactorKind::Password, FactorKind::Fido2]);
    let warnings = warnings_of(&fixture(), &ceremony, steps).await;
    assert!(warnings.is_empty(), "{warnings:?}");
}

/// The credential is stored by then, so a store that cannot list the methods
/// does not fail the registration.
#[tokio::test]
async fn a_failed_read_of_the_methods_keeps_the_registration() {
    let f = fixture();
    f.factors.fail_next_methods.store(true, Ordering::SeqCst);
    let warnings = warnings_of(&f, &Fido2Ceremony::Passkey, None).await;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_names_the_id_alone(&warnings[0], UNREAD);
}
