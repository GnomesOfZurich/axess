//! A node with a SPIRE agent and the workload it attests, for the blocks that
//! call the Workload API.

use std::error::Error;
use std::sync::Arc;
use std::time::Duration;

use axess::local_idp::LocalIdpFixture;
use axess::testing::spire_agent::{FakeJwtSvid, FakeSpireAgent, FakeX509Svid};
use axess::workload::TrustDomain;
use axess::workload::spire::{SpireClient, SpireError, X509Source};
use serde_json::json;

use super::tls::{self, Authority};

/// The trust domain of every [`Node`].
const TRUST_DOMAIN: &str = "prod.example.com";

/// A node of the trust domain `prod.example.com` and the one workload on it.
pub struct Node {
    /// The node's agent. It vouches for every token it is asked about, as one
    /// of the node's own workload.
    pub agent: FakeSpireAgent,
    /// The workload's client of that agent.
    pub client: SpireClient,
    /// A JWT-SVID a caller presents: `spiffe://prod.example.com/billing/acme`
    /// for `https://api.example.com`, which the agent's keys verify.
    pub token: String,
    spiffe_id: String,
    authority: Arc<Authority>,
}

impl Node {
    /// The node of `spiffe://prod.example.com/billing/acme`. Its agent issues
    /// that workload an X.509 SVID and a JWT SVID for
    /// `https://api.partner.example`.
    pub fn start() -> Result<Self, Box<dyn Error>> {
        let authority = Arc::new(Authority::new()?);
        Self::of(authority, "spiffe://prod.example.com/billing/acme")
    }

    /// Another node of the same trust domain, whose workload is `spiffe_id`.
    pub fn neighbour(&self, spiffe_id: &str) -> Result<Self, Box<dyn Error>> {
        Self::of(self.authority.clone(), spiffe_id)
    }

    fn of(authority: Arc<Authority>, spiffe_id: &str) -> Result<Self, Box<dyn Error>> {
        let agent = FakeSpireAgent::start_tcp()?;
        let svid = authority.svid(spiffe_id)?;
        agent.set_x509_svids(
            &[FakeX509Svid {
                spiffe_id: spiffe_id.to_owned(),
                cert_chain_der: svid.certificate.to_vec(),
                private_key_der: svid.key_der,
                bundle_der: authority.der().to_vec(),
                hint: String::new(),
            }],
            &[],
        );
        let (issuer, token) = super::billing_svid();
        agent.set_jwt_bundles(&[(TRUST_DOMAIN, issuer.jwks_json().as_bytes())]);
        agent.set_jwt_svids(&[jwt_svid(spiffe_id, "https://api.partner.example")]);
        let claims = json!({
            "sub": "spiffe://prod.example.com/billing/acme",
            "aud": ["https://api.example.com"],
            "tid": axess::testing::tenant("acme"),
        });
        if let serde_json::Value::Object(claims) = claims {
            agent.accept_validations("spiffe://prod.example.com/billing/acme", &claims);
        }
        let client =
            SpireClient::builder(agent.endpoint(), TrustDomain::new(TRUST_DOMAIN)?).build();
        Ok(Self {
            agent,
            client,
            token,
            spiffe_id: spiffe_id.to_owned(),
            authority,
        })
    }

    /// Has the agent issue the workload's next JWT SVID for `audience`.
    pub fn issue_for(&self, audience: &str) {
        self.agent
            .set_jwt_svids(&[jwt_svid(&self.spiffe_id, audience)]);
    }

    /// The source of the workload's X.509 SVID, which holds the first one.
    pub async fn x509(&self) -> Result<X509Source, SpireError> {
        let source = self.client.watch_x509()?;
        source.ready_within(Duration::from_secs(30)).await?;
        Ok(source)
    }

    /// Serves [`tls::serve`]'s route as the workload, to the workloads of the
    /// trust domain, and answers the base of its URLs.
    pub async fn serve(&self) -> Result<String, Box<dyn Error>> {
        let admitted = [TrustDomain::new(TRUST_DOMAIN)?];
        let config = self
            .x509()
            .await?
            .rustls_server_config(axess::tls::default_provider(), admitted)?;
        tls::serve(Arc::new(config)).await
    }
}

/// The JWT SVID of `spiffe_id` for `audience`.
fn jwt_svid(spiffe_id: &str, audience: &str) -> FakeJwtSvid {
    let token = super::minted(
        &LocalIdpFixture::new("https://spire.prod.example.com"),
        audience,
        spiffe_id,
        json!({}),
    );
    FakeJwtSvid {
        spiffe_id: spiffe_id.to_owned(),
        token,
        hint: String::new(),
    }
}
