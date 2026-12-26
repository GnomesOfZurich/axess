// The identity provider of the doc examples that verify a token. An example
// includes this file in one hidden line, so each of them shows only what an
// application writes.

/// An issuer, `https://idp.example.com`, with one ES256 key.
struct ExampleIssuer {
    key: rcgen::KeyPair,
}

impl ExampleIssuer {
    /// An issuer with a fresh key.
    fn new() -> Result<Self, rcgen::Error> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        Ok(Self { key })
    }

    /// The key set the issuer publishes.
    fn jwks(&self) -> Result<jsonwebtoken::jwk::JwkSet, serde_json::Error> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let point = self.key.public_key_raw(); // 0x04, then x and y
        serde_json::from_value(serde_json::json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "key-1",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        }]}))
    }

    /// A token of the issuer for the audience `example-api`, valid for an
    /// hour from `MockClock::reference_time()`, with the claims `claims`.
    fn token(&self, mut claims: serde_json::Value) -> Result<String, jsonwebtoken::errors::Error> {
        let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
        claims["iss"] = "https://idp.example.com".into();
        claims["aud"] = "example-api".into();
        claims["iat"] = now.into();
        claims["exp"] = (now + 3600).into();
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        header.kid = Some("key-1".into());
        let key = jsonwebtoken::EncodingKey::from_ec_der(&self.key.serialize_der());
        axess_factors::jwt::encode(&header, &claims, &key)
    }
}
