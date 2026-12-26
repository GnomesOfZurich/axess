//! An authenticator in software: it holds one passkey, answers a
//! registration challenge with its public key and a login challenge with a
//! signature, so `webauthn-rs` verifies both as it does a browser's answers.

use axess::authn::{AuthMethod, FactorKind, FactorStore, IdentityLookup, TenantId, User};
use axess::federation::fido2::DefaultFido2Provider;
use axess::{AuthSession, InMemoryBackend};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{
    PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid, WebauthnBuilder,
};

use super::{Acme, Answer, PASSWORD, RequestAuthn};

/// The relying-party id the authenticator answers for.
pub const RP_ID: &str = "example.com";

/// The origin of the page the authenticator answers on.
pub const ORIGIN: &str = "https://accounts.example.com";

/// The id of the credential the authenticator holds.
const CREDENTIAL_ID: &[u8; 16] = b"a-passkey-of-one";

/// The flags of an answer: the user was present and verified.
const USER_VERIFIED: u8 = 0x05;

/// The flag of a registration: the new credential follows.
const CREDENTIAL_FOLLOWS: u8 = 0x40;

/// The provider for [`RP_ID`] and [`ORIGIN`].
pub fn provider() -> Answer<DefaultFido2Provider> {
    let webauthn = WebauthnBuilder::new(RP_ID, &Url::parse(ORIGIN)?)?.build()?;
    Ok(DefaultFido2Provider::new(webauthn))
}

/// An authenticator with a key of its own.
pub struct Authenticator {
    key: rcgen::KeyPair,
    /// The user handle, once a registration challenge named it.
    handle: Option<String>,
}

impl Authenticator {
    /// An authenticator that holds a passkey of alice: she signs in on
    /// `session` by her password, registers it, and signs in by it alone from
    /// then on.
    pub async fn enrolled(
        acme: &Acme,
        authn: &RequestAuthn,
        session: &AuthSession,
    ) -> Answer<Self> {
        let mut authenticator = Self {
            key: rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?,
            handle: None,
        };
        authn
            .login_with_password("alice", "acme", PASSWORD, session)
            .await?;
        let challenge = authn.begin_fido2_registration(&acme.alice, session).await?;
        let created = authenticator.register(&challenge)?;
        authn
            .finish_fido2_registration(&acme.alice, &created, "laptop", session)
            .await?;
        let scope = acme.scope();
        let method = AuthMethod::sequential("passkey-only", vec![FactorKind::Fido2], scope);
        acme.store.save_method(&acme.scope(), method).await?;
        Ok(authenticator)
    }

    /// What `navigator.credentials.create()` answers to `challenge`.
    fn register(&mut self, challenge: &Value) -> Answer<RegisterPublicKeyCredential> {
        let handle = &challenge["publicKey"]["user"]["id"];
        self.handle = handle.as_str().map(str::to_owned);
        let mut data = authenticator_data(USER_VERIFIED | CREDENTIAL_FOLLOWS);
        data.extend([0; 16]); // the authenticator names no model
        data.extend([0, 16]);
        data.extend(CREDENTIAL_ID);
        // The public key in COSE form: an ES256 key on P-256, then x and y.
        let point = self.key.public_key_raw();
        data.extend([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        data.extend(&point[1..33]);
        data.extend([0x22, 0x58, 0x20]);
        data.extend(&point[33..65]);

        // {"fmt": "none", "attStmt": {}, "authData": <data>} in CBOR.
        let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        attestation.push(u8::try_from(data.len())?);
        attestation.extend(data);

        let id = URL_SAFE_NO_PAD.encode(CREDENTIAL_ID);
        Ok(serde_json::from_value(json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON":
                    URL_SAFE_NO_PAD.encode(client_data("webauthn.create", challenge)),
            }
        }))?)
    }

    /// What `navigator.credentials.get()` answers to `challenge`: the
    /// assertion, with the user handle stored beside the passkey.
    pub fn sign(&self, challenge: &Value) -> Answer<PublicKeyCredential> {
        let data = authenticator_data(USER_VERIFIED);
        let client_data = client_data("webauthn.get", challenge);
        let signed = [&data[..], &Sha256::digest(&client_data)].concat();
        let signature = rcgen::SigningKey::sign(&self.key, &signed)?;

        let id = URL_SAFE_NO_PAD.encode(CREDENTIAL_ID);
        Ok(serde_json::from_value(json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature),
                "userHandle": self.handle,
            }
        }))?)
    }
}

/// The hash of [`RP_ID`], `flags` and a signature counter that stays zero.
fn authenticator_data(flags: u8) -> Vec<u8> {
    let mut data = Sha256::digest(RP_ID).to_vec();
    data.extend([flags, 0, 0, 0, 0]);
    data
}

/// What a browser on [`ORIGIN`] has the authenticator sign.
fn client_data(ceremony: &str, challenge: &Value) -> Vec<u8> {
    json!({
        "type": ceremony,
        "challenge": challenge["publicKey"]["challenge"],
        "origin": ORIGIN,
        "crossOrigin": false,
    })
    .to_string()
    .into_bytes()
}

/// The application's own lookup of a user by the WebAuthn user handle, over
/// a store whose one account is alice's.
pub struct Users<'a>(pub &'a InMemoryBackend);

impl Users<'_> {
    /// The user of `tenant_id` with the handle `handle`.
    pub async fn user_by_webauthn_id(
        &self,
        tenant_id: &TenantId,
        handle: Uuid,
    ) -> Result<Option<User>, <InMemoryBackend as IdentityLookup>::Error> {
        let alice = self.0.find_user("alice", tenant_id).await?;
        Ok(alice.filter(|user| user.webauthn_id == Some(handle)))
    }
}
