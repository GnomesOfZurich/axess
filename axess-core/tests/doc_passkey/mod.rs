// A passkey in software for the doc example of the passwordless login, which
// includes this file in one hidden line and so shows only what an application
// writes. `fido2_passkeys/soft_authenticator.rs` is the one that registers.

/// A passkey for the relying party `example.com`, held by the user with the
/// WebAuthn handle `handle`.
struct ExamplePasskey {
    key: rcgen::KeyPair,
    handle: uuid::Uuid,
}

impl ExamplePasskey {
    /// The id of the credential, in base64url.
    const ID: &str = "YS1wYXNza2V5LW9mLW9uZQ";

    /// A passkey with a fresh key.
    fn new(handle: uuid::Uuid) -> Result<Self, rcgen::Error> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        Ok(Self { key, handle })
    }

    /// The credential as its registration stored it.
    fn stored(&self) -> Result<webauthn_rs::prelude::Passkey, serde_json::Error> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let point = self.key.public_key_raw(); // 0x04, then x and y
        serde_json::from_value(serde_json::json!({ "cred": {
            "cred_id": Self::ID,
            "cred": { "type_": "ES256", "key": { "EC_EC2": {
                "curve": "SECP256R1",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": URL_SAFE_NO_PAD.encode(&point[33..]),
            }}},
            "counter": 0, "transports": null, "user_verified": true,
            "backup_eligible": false, "backup_state": false,
            "registration_policy": "required", "extensions": {},
            "attestation": { "data": "None", "metadata": "None" },
            "attestation_format": "none",
        }}))
    }

    /// What `navigator.credentials.get()` answers to `challenge` on a page
    /// of `https://example.com`.
    fn sign(
        &self,
        challenge: &serde_json::Value,
    ) -> Result<webauthn_rs::prelude::PublicKeyCredential, Box<dyn std::error::Error>> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};

        // The relying party's hash, the flags for a present and verified
        // user, and a signature counter that stays zero.
        let mut data = Sha256::digest("example.com").to_vec();
        data.extend([0x05, 0, 0, 0, 0]);
        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge["publicKey"]["challenge"],
            "origin": "https://example.com",
            "crossOrigin": false,
        }))?;
        let signed = [&data[..], &Sha256::digest(&client_data)].concat();
        let signature = rcgen::SigningKey::sign(&self.key, &signed)?;
        Ok(serde_json::from_value(serde_json::json!({
            "id": Self::ID, "rawId": Self::ID, "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "signature": URL_SAFE_NO_PAD.encode(signature),
                "userHandle": URL_SAFE_NO_PAD.encode(self.handle),
            }
        }))?)
    }
}
