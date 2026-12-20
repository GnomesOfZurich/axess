#![cfg(all(
    feature = "aws-sts",
    feature = "gcp-wif",
    feature = "azure-fic",
    feature = "delegated-exchange",
    feature = "delegated-stored"
))]
//! The credential clients (the cloud STS adapters, the token exchange and
//! the stored delegation session) build their HTTP client when they are
//! made, so the trust anchors it believes are named then. On a host whose
//! trust store holds no certificate, as a container with no CA bundle,
//! `new` is refused, `new_with_trust_anchors` builds with the anchors it is
//! given, and those anchors stay when the client is built again with
//! settings.
//!
//! The store is emptied by pointing `SSL_CERT_FILE` at an empty file, which
//! the platform anchors read in place of the system store. The variable is
//! read when a client is built, and setting one in this process is not safe
//! beside other threads, so the check runs in a child process that this
//! binary starts with the variable set.

use std::sync::Arc;

use axess_clock::testing::MockClock;
use axess_core::delegated::error::DelegatedError;
use axess_core::delegated::exchange::TokenExchangeClient;
use axess_core::delegated::stored::{
    DelegatedProvider, MemoryDelegatedCredentialStore, StoredDelegationSession,
};
use axess_core::workload::outbound::cloud_sts::aws::{AwsStsClient, AwsStsError};
use axess_core::workload::outbound::cloud_sts::azure::{AzureFicClient, AzureFicError};
use axess_core::workload::outbound::cloud_sts::gcp::{
    GcpError, GcpServiceAccountImpersonator, GcpStsClient,
};
use axess_factors::egress::TrustAnchors;
use axess_identity::{TenantId, UserId};
use url::Url;

const PROBE_FLAG: &str = "AXESS_CREDENTIAL_CLIENTS_EMPTY_STORE_PROBE";
const PROBE: &str = "credential_clients_take_their_trust_anchors_before_they_build";

#[test]
fn credential_clients_take_their_trust_anchors_before_they_build() {
    if std::env::var(PROBE_FLAG).is_ok() {
        probe();
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "axess-core-credential-clients-empty-store-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let empty = dir.join("empty.pem");
    std::fs::write(&empty, b"").unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", PROBE, "--nocapture", "--test-threads=1"])
        .env(PROBE_FLAG, "1")
        .env("SSL_CERT_FILE", &empty)
        .env_remove("SSL_CERT_DIR")
        .status()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(status.success(), "the probe process failed");
}

/// In the child, where the platform store holds no certificate.
fn probe() {
    let _ = axess_core::tls::install_default_provider();
    let anchors = own_anchors();
    let settings =
        |settings: axess_factors::egress::ClientSettings| settings.user_agent("example-api");

    assert!(
        matches!(AwsStsClient::new(), Err(AwsStsError::ClientBuild(_))),
        "the AWS client built on an empty store"
    );
    AwsStsClient::new_with_trust_anchors(anchors.clone())
        .expect("the AWS client builds on the anchors it is given")
        .with_client_settings(settings)
        .expect("the AWS client keeps its anchors when built again");

    assert!(
        matches!(GcpStsClient::new(), Err(GcpError::ClientBuild(_))),
        "the GCP STS client built on an empty store"
    );
    GcpStsClient::new_with_trust_anchors(anchors.clone())
        .expect("the GCP STS client builds on the anchors it is given")
        .with_client_settings(settings)
        .expect("the GCP STS client keeps its anchors when built again");

    assert!(
        matches!(
            GcpServiceAccountImpersonator::new(),
            Err(GcpError::ClientBuild(_))
        ),
        "the GCP impersonator built on an empty store"
    );
    GcpServiceAccountImpersonator::new_with_trust_anchors(anchors.clone())
        .expect("the GCP impersonator builds on the anchors it is given")
        .with_client_settings(settings)
        .expect("the GCP impersonator keeps its anchors when built again");

    assert!(
        matches!(
            AzureFicClient::new("acme", "example-api"),
            Err(AzureFicError::ClientBuild(_))
        ),
        "the Azure client built on an empty store"
    );
    AzureFicClient::new_with_trust_anchors("acme", "example-api", anchors.clone())
        .expect("the Azure client builds on the anchors it is given")
        .with_client_settings(settings)
        .expect("the Azure client keeps its anchors when built again");

    let token_endpoint = Url::parse("https://idp.example/token").unwrap();
    assert!(
        matches!(
            TokenExchangeClient::new(token_endpoint.clone(), "example-api", None),
            Err(DelegatedError::ClientBuild(_))
        ),
        "the token exchange client built on an empty store"
    );
    TokenExchangeClient::new_with_trust_anchors(
        token_endpoint,
        "example-api",
        None,
        anchors.clone(),
    )
    .expect("the token exchange client builds on the anchors it is given")
    .with_client_settings(settings)
    .expect("the token exchange client keeps its anchors when built again");

    let provider = Arc::new(DelegatedProvider::new(
        "mail",
        Url::parse("https://idp.example/authorize").unwrap(),
        Url::parse("https://idp.example/token").unwrap(),
        "example-api",
        "secret",
        Url::parse("https://example.org/callback").unwrap(),
    ));
    let store = Arc::new(MemoryDelegatedCredentialStore::new());
    let tenant = TenantId::from_bytes([1; 16]);
    let user = UserId::from_bytes([2; 16]);
    let Err(refused) =
        StoredDelegationSession::new(Arc::clone(&provider), Arc::clone(&store), tenant, user)
    else {
        panic!("the stored delegation session built on an empty store");
    };
    assert!(
        matches!(refused, DelegatedError::ClientBuild(_)),
        "{refused:?}"
    );
    StoredDelegationSession::new_with_trust_anchors(provider, store, tenant, user, anchors)
        .expect("the stored delegation session builds on the anchors it is given")
        .with_clock(Arc::new(MockClock::at_reference()))
        .with_client_settings(settings)
        .expect("the stored delegation session keeps its anchors when built again");
}

/// A deployment's own set of one private root.
fn own_anchors() -> TrustAnchors {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "our root");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let root = params.self_signed(&key).unwrap();
    TrustAnchors::from_pem(root.pem().as_bytes()).expect("a root")
}
