// The issuer of the recipes' doc examples. An example includes this file in
// one hidden line, so each of them shows only what an application writes.

/// The issuer an example trusts, with its key.
struct ExampleIssuer(axess::local_idp::LocalIdpFixture);

impl ExampleIssuer {
    /// The issuer `url`, with a fresh key, at `MockClock::reference_time()`.
    fn new(url: &str) -> Self {
        let clock = std::sync::Arc::new(axess_clock::testing::MockClock::at_reference());
        Self(axess::local_idp::LocalIdpFixture::new(url).with_clock(clock))
    }

    /// The key set the issuer publishes, as a verifier holds it.
    fn jwks(&self) -> std::sync::Arc<std::sync::RwLock<jsonwebtoken::jwk::JwkSet>> {
        self.0.jwks_handle()
    }

    /// A token for `audience` with the claims `claims`, valid for five
    /// minutes from `MockClock::reference_time()`.
    fn token(&self, audience: &str, claims: serde_json::Value) -> String {
        use axess_clock::testing::{MockClock, Shift as _};

        let now = MockClock::reference_time();
        let expiry = now.plus(axess_clock::SignedDuration::minutes(5));
        let mut minted = axess::local_idp::MintClaims::new("workload", expiry)
            .with_audience(audience)
            .with_issued_at(now);
        if let serde_json::Value::Object(custom) = claims {
            minted.custom = custom;
        }
        self.0.mint(&minted)
    }
}
