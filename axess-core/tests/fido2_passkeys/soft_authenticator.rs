//! A software authenticator of one device model: it answers a registration
//! challenge with a packed attestation, signed by an attestation
//! certificate that a root of its own issued, so `webauthn-rs` verifies the
//! response as it would a hardware key's.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::*;

/// The credential id every response of the authenticator carries.
const CREDENTIAL_ID: &[u8] = b"soft-credential-0001";

/// One authenticator model, `aaguid`, and the root that attests it.
pub struct SoftAuthenticator {
    aaguid: Uuid,
    root: Vec<u8>,
    attestation_cert: Vec<u8>,
    attestation_key: rcgen::KeyPair,
    credential_key: rcgen::KeyPair,
}

impl SoftAuthenticator {
    /// An authenticator of the model `aaguid`, with a fresh root, an
    /// attestation certificate it issued and a credential key.
    pub fn new(aaguid: Uuid) -> Self {
        let root_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("root key");
        let mut root = rcgen::CertificateParams::new(Vec::<String>::new()).expect("root params");
        root.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        root.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        root.distinguished_name
            .push(rcgen::DnType::CommonName, "attestation root");
        let root_der = root.self_signed(&root_key).expect("root").der().to_vec();

        // What a packed attestation certificate must carry: a subject with
        // C, O, this OU and CN, and basic constraints saying it is no CA.
        let attestation_key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("attestation key");
        let mut leaf = rcgen::CertificateParams::new(Vec::<String>::new()).expect("leaf params");
        leaf.is_ca = rcgen::IsCa::ExplicitNoCa;
        for (field, value) in [
            (rcgen::DnType::CountryName, "US"),
            (rcgen::DnType::OrganizationName, "Example"),
            (
                rcgen::DnType::OrganizationalUnitName,
                "Authenticator Attestation",
            ),
            (rcgen::DnType::CommonName, "soft authenticator"),
        ] {
            leaf.distinguished_name.push(field, value);
        }
        let issuer = rcgen::Issuer::from_params(&root, &root_key);
        let attestation_cert = leaf
            .signed_by(&attestation_key, &issuer)
            .expect("attestation certificate")
            .der()
            .to_vec();

        SoftAuthenticator {
            aaguid,
            root: root_der,
            attestation_cert,
            attestation_key,
            credential_key: rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                .expect("credential key"),
        }
    }

    /// A trust anchor holding this authenticator's root, vouching for the
    /// device models `aaguids`.
    pub fn anchor(&self, aaguids: &[Uuid]) -> AttestationCaList {
        let mut builder = AttestationCaListBuilder::new();
        for aaguid in aaguids {
            builder
                .insert_device_der(&self.root, *aaguid, "test".into(), Default::default())
                .expect("root");
        }
        builder.build()
    }

    /// The response to `challenge` (a registration challenge as the service
    /// answers it), made at `origin` for the relying party `rp_id`.
    pub fn register(
        &self,
        challenge: &serde_json::Value,
        rp_id: &str,
        origin: &str,
    ) -> RegisterPublicKeyCredential {
        let client_data = serde_json::to_vec(&serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge["publicKey"]["challenge"],
            "origin": origin,
            "crossOrigin": false,
        }))
        .expect("client data");
        let auth_data = self.authenticator_data(rp_id);

        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature = rcgen::SigningKey::sign(&self.attestation_key, &signed).expect("signature");

        let mut statement = map(3);
        statement.extend(text("alg"));
        statement.extend(negative(7));
        statement.extend(text("sig"));
        statement.extend(bytes(&signature));
        statement.extend(text("x5c"));
        statement.extend(head(4, 1));
        statement.extend(bytes(&self.attestation_cert));

        let mut attestation = map(3);
        attestation.extend(text("fmt"));
        attestation.extend(text("packed"));
        attestation.extend(text("attStmt"));
        attestation.extend(statement);
        attestation.extend(text("authData"));
        attestation.extend(bytes(&auth_data));

        let id = URL_SAFE_NO_PAD.encode(CREDENTIAL_ID);
        serde_json::from_value(serde_json::json!({
            "id": id, "rawId": id, "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(attestation),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
            }
        }))
        .expect("registration response")
    }

    /// The authenticator data: the relying party's hash, the user present
    /// and verified and attested-data flags, a zero counter, and the
    /// attested credential (model, id and ES256 public key).
    fn authenticator_data(&self, rp_id: &str) -> Vec<u8> {
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(0x45);
        data.extend_from_slice(&[0, 0, 0, 0]);
        data.extend_from_slice(self.aaguid.as_bytes());
        let id_len = u16::try_from(CREDENTIAL_ID.len()).expect("id length");
        data.extend_from_slice(&id_len.to_be_bytes());
        data.extend_from_slice(CREDENTIAL_ID);

        // The uncompressed point: 0x04, then x and y.
        let point = self.credential_key.public_key_raw();
        let mut key = map(5);
        key.extend([0x01, 0x02]); // kty: EC2
        key.extend([0x03]); // alg: ES256
        key.extend(negative(7));
        key.extend(negative(1)); // crv: P-256
        key.extend([0x01]);
        key.extend(negative(2)); // x
        key.extend(bytes(&point[1..33]));
        key.extend(negative(3)); // y
        key.extend(bytes(&point[33..65]));
        data.extend(key);
        data
    }
}

/// A CBOR item head: major type `major` with argument `len`.
fn head(major: u8, len: usize) -> Vec<u8> {
    let major = major << 5;
    match u8::try_from(len) {
        Ok(small) if small < 24 => vec![major | small],
        Ok(byte) => vec![major | 24, byte],
        Err(_) => {
            let len = u16::try_from(len).expect("a short CBOR item");
            let mut out = vec![major | 25];
            out.extend_from_slice(&len.to_be_bytes());
            out
        }
    }
}

fn map(entries: usize) -> Vec<u8> {
    head(5, entries)
}

/// The CBOR negative integer `-n`.
fn negative(n: usize) -> Vec<u8> {
    head(1, n - 1)
}

fn bytes(value: &[u8]) -> Vec<u8> {
    let mut out = head(2, value.len());
    out.extend_from_slice(value);
    out
}

fn text(value: &str) -> Vec<u8> {
    let mut out = head(3, value.len());
    out.extend_from_slice(value.as_bytes());
    out
}
