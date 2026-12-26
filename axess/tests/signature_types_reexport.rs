//! The facade names the types that its own items carry in their public
//! signatures, so an adopter can write them down (a field, a helper's
//! parameter, a match arm's binding) without a direct dependency on the
//! crates beneath.

#[test]
fn the_hotp_lock_state_is_reachable_from_the_facade() {
    // The type of `HotpConfig::throttle`, which a literal fills with
    // `Default::default()`: unlocked, with no locks counted.
    let throttle = axess::authn::HotpThrottle::default();
    assert_eq!(
        format!("{throttle:?}"),
        "HotpThrottle { locked_until: None, lockouts: 0 }"
    );
}

#[test]
fn the_weak_key_refusal_is_reachable_from_the_facade() {
    let refused: Option<axess::session::WeakKeyError> = None;
    assert!(refused.is_none());
}

// Every delegated feature, the umbrella and `delegated-stored-encrypted`
// among them, turns on the facade's own `delegated` module.
#[cfg(any(
    feature = "delegated",
    feature = "delegated-stored",
    feature = "delegated-stored-encrypted",
    feature = "delegated-exchange"
))]
#[test]
fn the_client_build_cause_is_reachable_from_the_facade() {
    fn cause(
        error: &axess::delegated::error::DelegatedError,
    ) -> Option<&axess::delegated::ClientBuildError> {
        match error {
            axess::delegated::error::DelegatedError::ClientBuild(cause) => Some(cause),
            _ => None,
        }
    }
    assert!(cause(&axess::delegated::error::DelegatedError::NotConnected).is_none());
}

// The umbrella `cloud-sts` turns on the facade's own STS features.
#[cfg(any(
    feature = "cloud-sts",
    feature = "aws-sts",
    feature = "azure-fic",
    feature = "gcp-wif"
))]
#[test]
fn the_sts_client_build_cause_is_reachable_from_the_facade() {
    let cause: Option<&axess::workload::ClientBuildError> = None;
    assert!(cause.is_none());
}

// `fapi` is an alias for `oauth`: the profile's types come with `oauth`.
#[cfg(feature = "oauth")]
#[test]
fn the_fapi_profile_types_come_with_oauth() {
    let config = axess::federation::oauth::FapiConfig::default();
    assert!(matches!(
        config.sender_constraint,
        axess::federation::oauth::SenderConstraint::DPoP
    ));
}

// `FapiConfig::jws_policy`, `OAuthProviderBuilder::with_id_token_policy` and
// `TenantIdTokens::policy` carry a `JwsPolicy`: it comes with `oauth`, beside
// them, whichever crate chose the JWT backend.
#[cfg(feature = "oauth")]
#[test]
fn the_jws_policy_comes_with_oauth() {
    let config = axess::federation::oauth::FapiConfig::default();
    let policy: axess::federation::oauth::JwsPolicy = config.jws_policy;
    assert_eq!(policy, axess::federation::oauth::JwsPolicy::fapi2());
    let refused: Result<_, axess::federation::oauth::JwsPolicyError> =
        policy.with_min_rsa_bits(1024);
    assert!(refused.is_err());
}

#[cfg(feature = "social")]
#[test]
fn the_social_client_build_cause_is_reachable_from_the_facade() {
    fn cause(error: &axess::social::SocialError) -> Option<&axess::social::ClientBuildError> {
        match error {
            axess::social::SocialError::ClientBuild(cause) => Some(cause),
            _ => None,
        }
    }
    let missing =
        axess::social::SocialError::ClientBuild(axess::social::ClientBuildError::NoCryptoProvider);
    assert!(matches!(
        cause(&missing),
        Some(axess::social::ClientBuildError::NoCryptoProvider)
    ));
}

// Each delegated feature builds an HTTP client, which runs on the crypto
// provider the process installed, so each brings the installer with it.
#[cfg(any(
    feature = "delegated-exchange",
    feature = "delegated-stored",
    feature = "delegated-stored-encrypted"
))]
#[test]
fn the_crypto_provider_installer_comes_with_every_delegated_feature() {
    // No test in this binary checks a refusal, so installing is harmless.
    assert_eq!(axess::tls::install_default_provider(), Ok(()));
    assert_eq!(
        axess::tls::install_default_provider(),
        Ok(()),
        "the provider installed first stays, and the call says it is in force"
    );
}

// `oauth` re-exports the egress policy, so it names what the policy's
// builders take and return and the bounds they hold a credential client to.
#[cfg(feature = "oauth")]
#[test]
fn the_egress_client_build_types_come_with_oauth() {
    use axess::federation::oauth::{
        ClientBuildError, ClientSettings, EgressClient, EgressPolicy,
        MAX_CREDENTIAL_CONNECT_TIMEOUT, MAX_CREDENTIAL_REQUEST_TIMEOUT,
    };
    let build: fn(EgressPolicy) -> Result<EgressClient, ClientBuildError> =
        |policy| policy.build_credential_client(|settings: ClientSettings| settings);
    axess::tls::install_default_provider().expect("the default provider is in force");
    let client = build(EgressPolicy::screened()).expect("a provider is installed");
    assert_eq!(
        client.request_timeout(),
        Some(MAX_CREDENTIAL_REQUEST_TIMEOUT)
    );
    assert_eq!(
        client.connect_timeout(),
        Some(MAX_CREDENTIAL_CONNECT_TIMEOUT)
    );
    let missing = ClientBuildError::NoCryptoProvider;
    assert!(matches!(missing, ClientBuildError::NoCryptoProvider));
}

// The tls module names the strict provider and its installer beside the
// default ones.
#[cfg(feature = "outbound-mtls")]
#[test]
fn the_strict_tls_provider_and_its_installer_come_with_the_tls_module() {
    assert_eq!(
        axess::tls::cnsa_transition_provider().cipher_suites.len(),
        1
    );
    // No test in this binary checks a refusal, so installing is harmless.
    axess::tls::install_default_provider().expect("the default provider is in force");
    assert_eq!(
        axess::tls::install_cnsa_transition_provider(),
        Err(axess::tls::OtherProviderInstalled),
        "the provider installed first stays, and the call says so"
    );
}

#[cfg(feature = "local-idp")]
#[test]
fn the_lifetime_fault_of_a_refused_mint_is_reachable_from_the_facade() {
    use axess::local_idp::{IssuanceError, LifetimeFault, MemoryLocalIdpKeyStoreError};

    fn fault(refused: &IssuanceError<MemoryLocalIdpKeyStoreError>) -> Option<LifetimeFault> {
        match refused {
            IssuanceError::InvalidLifetime(fault) => Some(*fault),
            _ => None,
        }
    }
    let refused = IssuanceError::InvalidLifetime(LifetimeFault::AlreadyExpired);
    assert_eq!(fault(&refused), Some(LifetimeFault::AlreadyExpired));
}
