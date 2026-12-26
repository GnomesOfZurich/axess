//! What the FAPI profile demands of the client, and that a provider built
//! under it holds its ID tokens to the profile.

use super::client_auth::tests::builder;
use super::fapi_profile::check_client_and_par;
use super::*;
use crate::client_assertion::{ClientAssertionSigner, tests::EC_PKCS8};
use crate::jwt::policy::JwsPolicy;
use crate::oauth::types::SenderConstraint;
use jsonwebtoken::Algorithm;
use rsa::pkcs1::EncodeRsaPrivateKey as _;
use serde_json::json;

fn rsa_signer(bits: usize) -> ClientAssertionSigner {
    let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits).expect("rsa key");
    let pem = key.to_pkcs1_pem(Default::default()).expect("a PEM");
    ClientAssertionSigner::from_pem("client-1", &pem, Algorithm::PS256).expect("a signer")
}

fn ec_signer() -> ClientAssertionSigner {
    ClientAssertionSigner::from_pem("client-1", EC_PKCS8, Algorithm::ES256).expect("a signer")
}

/// The refusal of a client under `config`, or an empty text for none.
fn refusal(config: &FapiConfig, signer: Option<&ClientAssertionSigner>, par: bool) -> String {
    check_client_and_par(config, signer, par).map_or_else(|e| e.to_string(), |()| String::new())
}

/// A client proves itself by an assertion or by its certificate, and its
/// requests are pushed.
#[test]
fn the_profile_wants_pushed_requests_and_no_shared_secret() {
    let dpop = FapiConfig::default();
    let mtls = FapiConfig {
        sender_constraint: SenderConstraint::Mtls {
            client_cert_path: "client.pem".into(),
            client_key_path: "client.key".into(),
        },
        ..FapiConfig::default()
    };
    let signer = ec_signer();
    assert_eq!(refusal(&dpop, Some(&signer), true), "");
    assert_eq!(refusal(&mtls, Some(&signer), true), "");
    assert_eq!(refusal(&mtls, None, true), "", "the certificate proves it");
    assert!(refusal(&dpop, None, true).contains("does not allow a client secret"));
    for config in [&dpop, &mtls] {
        let refused = refusal(config, Some(&signer), false);
        assert!(
            refused.contains("pushed_authorization_request_endpoint"),
            "{refused}"
        );
    }
}

/// An assertion is signed under the profile's policy: its algorithm is one
/// of the policy's, and an RSA key is at least of the policy's floor.
#[test]
fn an_assertion_key_is_held_to_the_profiles_policy() {
    let under = |floor: u32| FapiConfig {
        jws_policy: JwsPolicy::fapi2().with_min_rsa_bits(floor).unwrap(),
        ..FapiConfig::default()
    };
    let signer = rsa_signer(2056);
    assert_eq!(refusal(&under(2048), Some(&signer), true), "");
    assert_eq!(
        refusal(&under(2056), Some(&signer), true),
        "",
        "at the floor"
    );
    let refused = refusal(&under(2064), Some(&signer), true);
    assert!(
        refused.contains("2056 bits") && refused.contains("2064-bit"),
        "{refused}"
    );

    let pss_only = FapiConfig {
        jws_policy: JwsPolicy::new([Algorithm::PS256]).unwrap(),
        ..FapiConfig::default()
    };
    let refused = refusal(&pss_only, Some(&ec_signer()), true);
    assert!(refused.contains("ES256 is outside it"), "{refused}");
}

/// A provider built under the profile refuses an ID token that lives too
/// long, whatever else verified; one built without it does not.
#[tokio::test]
async fn a_provider_under_the_profile_applies_its_id_token_limits() {
    let without = builder(true).await.build().expect("build");
    let day = 86_400;
    assert!(without.enforce_fapi_id_token(day, &json!({})).is_ok());

    let under = builder(true)
        .await
        .with_dpop()
        .with_par_endpoint("https://idp.example/par")
        .with_fapi(FapiConfig {
            jws_policy: JwsPolicy::new([Algorithm::RS256, Algorithm::ES256]).unwrap(),
            ..FapiConfig::default()
        })
        .build()
        .expect("build");
    assert!(under.enforce_fapi_id_token(300, &json!({})).is_ok());
    let refused = under
        .enforce_fapi_id_token(day, &json!({}))
        .expect_err("an ID token of a day");
    assert!(
        matches!(refused, OAuthError::IdTokenValidation(_)),
        "{refused:?}"
    );
}

/// A provider answers with the profile it was built under, and requires a
/// signed authorization response when the profile does: its caller refuses
/// a plain one by that answer.
#[tokio::test]
async fn a_provider_reports_its_profile_and_asks_for_a_signed_response_by_it() {
    for require_jarm in [false, true] {
        let provider = builder(true)
            .await
            .with_dpop()
            .with_par_endpoint("https://idp.example/par")
            .with_fapi(FapiConfig {
                jws_policy: JwsPolicy::new([Algorithm::RS256, Algorithm::ES256]).unwrap(),
                max_id_token_lifetime: std::time::Duration::from_secs(120),
                require_jarm,
                ..FapiConfig::default()
            })
            .build()
            .expect("build");
        let reported = provider.fapi_config().expect("the profile");
        assert_eq!(reported.max_id_token_lifetime.as_secs(), 120);
        assert_eq!(reported.require_jarm, require_jarm);
        assert_eq!(provider.authorization_response_jwt_required(), require_jarm);
    }
}
