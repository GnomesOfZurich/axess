//! [`MockFido2Provider`]: a provider that refuses every ceremony.

use super::{Fido2Authentication, Fido2Ceremony, Fido2Key, Fido2Provider, Fido2Registration};
use webauthn_rs::prelude::*;

/// A [`Fido2Provider`] that refuses every ceremony, for tests of what an
/// application does then.
///
/// No registration and no login can complete with it, unlike with
/// `MockOAuthProvider`: `webauthn-rs` gives out the result of a ceremony only
/// for an authenticator's answer that it has checked itself. A test of a
/// passkey that works needs two things:
///
/// - the real provider, [`DefaultFido2Provider`](super::DefaultFido2Provider),
///   over a `WebauthnBuilder` for the test's origin;
/// - an authenticator that signs: one in software for a test in process, as
///   [`checks/book/src/setup/factors/passkey.rs`](https://github.com/GnomesOfZurich/axess/blob/main/checks/book/src/setup/factors/passkey.rs)
///   of the repository holds as a model, or the browser's virtual authenticator
///   (WebDriver, or `WebAuthn.addVirtualAuthenticator` of the Chrome DevTools
///   protocol) for a test through the page.
pub struct MockFido2Provider {
    rp_id: String,
}

impl MockFido2Provider {
    /// Construct a new mock provider that always fails ceremony calls. Its
    /// relying-party id is `localhost`; change it with
    /// [`with_relying_party_id`](Self::with_relying_party_id).
    pub fn new() -> Self {
        Self {
            rp_id: "localhost".to_string(),
        }
    }

    /// The relying-party id [`Fido2Provider::relying_party_id`] reports.
    #[must_use]
    pub fn with_relying_party_id(mut self, rp_id: impl Into<String>) -> Self {
        self.rp_id = rp_id.into();
        self
    }
}

impl Default for MockFido2Provider {
    fn default() -> Self {
        Self::new()
    }
}

impl Fido2Provider for MockFido2Provider {
    fn relying_party_id(&self) -> &str {
        &self.rp_id
    }

    fn start_authentication(
        &self,
        ceremony: &Fido2Ceremony,
        credentials: &[Fido2Key],
    ) -> WebauthnResult<(RequestChallengeResponse, Fido2Authentication)> {
        tracing::debug!(
            target: "axess::testing::mock_fido2",
            %ceremony,
            credential_count = credentials.len(),
            "MockFido2Provider::start_authentication rejected",
        );
        Err(WebauthnError::CredentialNotFound)
    }

    fn finish_authentication(
        &self,
        assertion: &PublicKeyCredential,
        state: &Fido2Authentication,
    ) -> WebauthnResult<AuthenticationResult> {
        tracing::debug!(
            target: "axess::testing::mock_fido2",
            credential_id = ?assertion.id,
            ceremony = %state.ceremony(),
            "MockFido2Provider::finish_authentication rejected",
        );
        Err(WebauthnError::CredentialNotFound)
    }

    fn start_registration(
        &self,
        ceremony: &Fido2Ceremony,
        user_id: uuid::Uuid,
        user_name: &str,
        display_name: &str,
        exclude: Option<Vec<CredentialID>>,
    ) -> WebauthnResult<(CreationChallengeResponse, Fido2Registration)> {
        tracing::debug!(
            target: "axess::testing::mock_fido2",
            %ceremony,
            %user_id,
            user_name,
            display_name,
            exclude_count = exclude.as_ref().map(Vec::len).unwrap_or(0),
            "MockFido2Provider::start_registration rejected",
        );
        Err(WebauthnError::CredentialNotFound)
    }

    fn finish_registration(
        &self,
        response: &RegisterPublicKeyCredential,
        state: &Fido2Registration,
    ) -> WebauthnResult<Fido2Key> {
        tracing::debug!(
            target: "axess::testing::mock_fido2",
            credential_id = ?response.id,
            ceremony = %state.ceremony(),
            "MockFido2Provider::finish_registration rejected",
        );
        Err(WebauthnError::CredentialNotFound)
    }

    fn start_discoverable_authentication(
        &self,
    ) -> WebauthnResult<(RequestChallengeResponse, DiscoverableAuthentication)> {
        tracing::debug!(
            target: "axess::testing::mock_fido2",
            "MockFido2Provider::start_discoverable_authentication rejected",
        );
        Err(WebauthnError::CredentialNotFound)
    }

    fn finish_discoverable_authentication(
        &self,
        assertion: &PublicKeyCredential,
        _: DiscoverableAuthentication,
        keys: &[DiscoverableKey],
    ) -> WebauthnResult<AuthenticationResult> {
        tracing::debug!(
            target: "axess::testing::mock_fido2",
            credential_id = ?assertion.id,
            discoverable_key_count = keys.len(),
            "MockFido2Provider::finish_discoverable_authentication rejected",
        );
        Err(WebauthnError::CredentialNotFound)
    }
}
