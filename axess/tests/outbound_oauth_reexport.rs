//! An application with `outbound-oauth` alone names, through the facade, what
//! the outbound client is built with: the signer of `private_key_jwt`, and
//! the policy and the settings of its HTTP client.
#![cfg(feature = "outbound-oauth")]

use axess::workload::outbound::oauth_client::{
    Algorithm, ClientAssertionError, ClientAssertionSigner, ClientAuthMethod, ClientSettings,
    EgressPolicy, EgressRefusal, OutboundOAuthClient, SignerSpec,
};

/// The method that signs as `client_id` with the key a stored `spec` shapes.
fn signing(
    client_id: &str,
    pem: &str,
    spec: &SignerSpec,
) -> Result<ClientAuthMethod, ClientAssertionError> {
    let signer = ClientAssertionSigner::from_spec(client_id, pem, spec)?;
    Ok(ClientAuthMethod::PrivateKeyJwt(Box::new(signer)))
}

/// The settings an application keeps for each of its HTTP clients.
fn named(settings: ClientSettings) -> ClientSettings {
    settings.user_agent("example-api/1.0")
}

#[test]
fn what_the_outbound_client_is_built_with_is_named_by_the_facade() {
    let checked = |policy: EgressPolicy| -> Result<(), EgressRefusal> {
        policy.check_url("http://127.0.0.1:9/token", "token URL")
    };
    let refusal = checked(EgressPolicy::screened()).expect_err("a loopback token URL");
    assert!(refusal.to_string().contains("token URL"));
    assert!(checked(EgressPolicy::screened_allowing_loopback_http()).is_ok());

    let refused = ClientAssertionSigner::from_pem("example-api", "", Algorithm::HS256);
    assert!(refused.is_err(), "a symmetric algorithm");
    let stored: Option<SignerSpec> = None;
    let method = stored.map(|spec| signing("example-api", "", &spec));
    assert!(method.is_none());
    let client: Option<OutboundOAuthClient> = None;
    let configured = client.map(|client| client.with_client_settings(named));
    assert!(configured.is_none());
}
