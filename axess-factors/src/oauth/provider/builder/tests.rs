//! `tests`: the unit tests of `builder.rs`.

use super::*;

fn pin(algorithms: &[jsonwebtoken::Algorithm]) -> JwsPolicy {
    JwsPolicy::new(algorithms.iter().copied()).unwrap()
}

fn mtls() -> SenderConstraint {
    SenderConstraint::Mtls {
        client_cert_path: "c".into(),
        client_key_path: "k".into(),
    }
}

/// The resolution table: the profile's constraint decides, a policy it
/// contradicts is refused, and without a profile the policy and the
/// advertisement decide.
#[test]
fn dpop_resolves_from_the_profile_then_the_policy_then_the_advertisement() {
    use DpopAlgorithm::{Es256, Es384};
    use DpopPolicy::*;
    let dpop = SenderConstraint::DPoP;
    let mtls = mtls();
    let es256 = Some(DpopAlgorithms::only(Es256));
    let es384 = Some(DpopAlgorithms::only(Es384));
    let both = Some(DPOP_SIGNING_ALGS);
    for advertised in [both, es384, es256, None] {
        assert_eq!(
            resolve_dpop(Advertised, None, advertised, Some(&dpop)).unwrap(),
            Some(Es256)
        );
        assert_eq!(
            resolve_dpop(Required, None, advertised, Some(&dpop)).unwrap(),
            Some(Es256)
        );
        assert!(resolve_dpop(Off, None, advertised, Some(&dpop)).is_err());
        assert_eq!(
            resolve_dpop(Advertised, None, advertised, Some(&mtls)).unwrap(),
            None
        );
        assert_eq!(
            resolve_dpop(Off, None, advertised, Some(&mtls)).unwrap(),
            None
        );
        assert!(resolve_dpop(Required, None, advertised, Some(&mtls)).is_err());
        assert_eq!(resolve_dpop(Off, None, advertised, None).unwrap(), None);
    }
    for (advertised, signs) in [(both, Es384), (es384, Es384), (es256, Es256)] {
        for policy in [Advertised, Required] {
            assert_eq!(
                resolve_dpop(policy, None, advertised, None).unwrap(),
                Some(signs)
            );
        }
    }
    assert_eq!(resolve_dpop(Advertised, None, None, None).unwrap(), None);
    assert!(resolve_dpop(Required, None, None, None).is_err());
}

/// A pin replaces the chosen algorithm where the IdP lists it, and
/// `ES256` under the profile; a pin the IdP does not list, or `ES384`
/// under the profile, is refused; an unbound provider ignores it.
#[test]
fn a_pinned_dpop_algorithm_is_one_the_idp_lists_or_the_profiles() {
    use DpopAlgorithm::{Es256, Es384};
    use DpopPolicy::*;
    let dpop = SenderConstraint::DPoP;
    let both = Some(DPOP_SIGNING_ALGS);
    let es384 = Some(DpopAlgorithms::only(Es384));
    for policy in [Advertised, Required] {
        assert_eq!(
            resolve_dpop(policy, Some(Es256), both, None).unwrap(),
            Some(Es256)
        );
        assert_eq!(
            resolve_dpop(policy, Some(Es384), both, None).unwrap(),
            Some(Es384)
        );
        assert!(resolve_dpop(policy, Some(Es256), es384, None).is_err());
        assert_eq!(
            resolve_dpop(policy, Some(Es256), None, Some(&dpop)).unwrap(),
            Some(Es256)
        );
        assert!(resolve_dpop(policy, Some(Es384), both, Some(&dpop)).is_err());
    }
    assert_eq!(resolve_dpop(Off, Some(Es384), es384, None).unwrap(), None);
    assert_eq!(
        resolve_dpop(Advertised, Some(Es384), None, None).unwrap(),
        None
    );
    assert_eq!(
        resolve_dpop(Advertised, Some(Es384), both, Some(&mtls())).unwrap(),
        None
    );
}

/// Every algorithm the ID-token verifier names that a policy can hold.
fn every_algorithm() -> Vec<CoreJwsSigningAlgorithm> {
    use CoreJwsSigningAlgorithm as O;
    vec![
        O::RsaSsaPkcs1V15Sha256,
        O::RsaSsaPkcs1V15Sha384,
        O::RsaSsaPkcs1V15Sha512,
        O::RsaSsaPssSha256,
        O::RsaSsaPssSha384,
        O::RsaSsaPssSha512,
        O::EcdsaP256Sha256,
        O::EcdsaP384Sha384,
        O::EdDsa,
    ]
}

/// The algorithms of the policy that `pin` and `fapi` resolve to, with
/// every algorithm advertised.
fn resolved(
    pin: Option<&JwsPolicy>,
    fapi: Option<&FapiConfig>,
) -> Result<Vec<jsonwebtoken::Algorithm>, OAuthError> {
    resolve_jws_policies(pin, fapi, &every_algorithm(), false)
        .map(|(policy, _)| policy.algorithms().collect())
}

/// A pin narrows the profile and never widens it; a pin the profile
/// shares nothing with is refused; each alone is taken as it is, and
/// with neither the default policy holds.
#[test]
fn a_pin_narrows_the_profile_and_one_outside_it_is_refused() {
    use jsonwebtoken::Algorithm as J;
    let fapi = FapiConfig::default();
    assert_eq!(
        resolved(Some(&pin(&[J::PS256])), Some(&fapi)).unwrap(),
        [J::PS256]
    );
    assert_eq!(
        resolved(Some(&pin(&[J::RS256, J::ES256])), Some(&fapi)).unwrap(),
        [J::ES256]
    );
    let outside = resolved(Some(&pin(&[J::RS256])), Some(&fapi));
    assert!(matches!(outside, Err(OAuthError::Config(m)) if m.contains("shares no")));

    assert_eq!(
        resolved(None, Some(&fapi)).unwrap(),
        [J::PS256, J::ES256, J::EdDSA]
    );
    assert_eq!(resolved(Some(&pin(&[J::RS256])), None).unwrap(), [J::RS256]);
    assert_eq!(
        resolved(None, None).unwrap(),
        JwsPolicy::default().algorithms().collect::<Vec<_>>()
    );
}

/// A pin under the profile keeps the higher of the two RSA floors.
#[test]
fn a_pin_under_the_profile_keeps_the_higher_rsa_floor() {
    let ps256 = pin(&[jsonwebtoken::Algorithm::PS256]);
    let raised = FapiConfig {
        jws_policy: JwsPolicy::fapi2().with_min_rsa_bits(3072).unwrap(),
        ..FapiConfig::default()
    };
    let (policy, _) =
        resolve_jws_policies(Some(&ps256), Some(&raised), &every_algorithm(), false).unwrap();
    assert_eq!(policy.min_rsa_bits(), 3072);
}

/// The ID token's algorithms are the policy's that the IdP advertises;
/// a policy that shares nothing with them is refused, naming both.
#[test]
fn the_id_token_policy_is_held_to_the_advertised_list() {
    use CoreJwsSigningAlgorithm as O;
    use jsonwebtoken::Algorithm as J;
    let advertised = [O::RsaSsaPkcs1V15Sha256, O::EdDsa, O::HmacSha256];
    let (policy, id_token) = resolve_jws_policies(None, None, &advertised, false).unwrap();
    assert_eq!(policy, JwsPolicy::default());
    assert_eq!(id_token, [O::RsaSsaPkcs1V15Sha256]);

    let es256 = pin(&[J::ES256]);
    match resolve_jws_policies(Some(&es256), None, &advertised, false) {
        Err(OAuthError::Config(m)) => {
            assert!(m.contains("RS256") && m.contains("ES256"), "{m}");
        }
        other => panic!("expected Config, got {other:?}"),
    }
    assert!(resolve_jws_policies(None, None, &[], false).is_err());
}

/// With the client secret allowed, the `HS*` algorithms the IdP
/// advertises join the policy's, and are enough alone; without it they
/// are never verified under.
#[test]
fn the_advertised_hs_algorithms_join_only_with_the_client_secret() {
    use CoreJwsSigningAlgorithm as O;
    let advertised = [O::RsaSsaPkcs1V15Sha256, O::HmacSha256, O::HmacSha512];
    let (_, id_token) = resolve_jws_policies(None, None, &advertised, true).unwrap();
    assert_eq!(
        id_token,
        [O::RsaSsaPkcs1V15Sha256, O::HmacSha256, O::HmacSha512]
    );

    let only_symmetric = [O::HmacSha384];
    match resolve_jws_policies(None, None, &only_symmetric, false) {
        Err(OAuthError::Config(m)) => assert!(m.contains("HS384"), "{m}"),
        other => panic!("expected Config, got {other:?}"),
    }
    let (_, id_token) = resolve_jws_policies(None, None, &only_symmetric, true).unwrap();
    assert_eq!(id_token, [O::HmacSha384]);

    let es256 = pin(&[jsonwebtoken::Algorithm::ES256]);
    match resolve_jws_policies(Some(&es256), None, &[O::RsaSsaPkcs1V15Sha256], true) {
        Err(OAuthError::Config(m)) => {
            assert!(m.contains("RS256") && m.contains("HS256"), "{m}");
        }
        other => panic!("expected Config, got {other:?}"),
    }
}

/// The ID-token verifier reads no RSA key over 4096 bits, so a policy
/// whose RSA floor is above that, with an RSA algorithm left for ID
/// tokens, is refused at build naming the ceiling. With no RSA algorithm
/// left for ID tokens, or with a floor of 4096, it builds.
#[test]
fn an_id_token_rsa_floor_above_the_verifiers_ceiling_is_refused() {
    use CoreJwsSigningAlgorithm as O;
    let raised = JwsPolicy::default().with_min_rsa_bits(7680).unwrap();
    for advertised in [
        vec![O::RsaSsaPkcs1V15Sha256],
        vec![O::RsaSsaPssSha384, O::EcdsaP256Sha256],
    ] {
        match resolve_jws_policies(Some(&raised), None, &advertised, false) {
            Err(OAuthError::Config(m)) => {
                assert!(m.contains("7680") && m.contains("4096"), "{m}");
            }
            other => panic!("expected Config for {advertised:?}, got {other:?}"),
        }
    }
    let fapi = FapiConfig {
        jws_policy: JwsPolicy::fapi2().with_min_rsa_bits(8192).unwrap(),
        ..FapiConfig::default()
    };
    assert!(matches!(
        resolve_jws_policies(None, Some(&fapi), &every_algorithm(), false),
        Err(OAuthError::Config(_))
    ));

    let (_, id_token) =
        resolve_jws_policies(Some(&raised), None, &[O::EcdsaP256Sha256], false).unwrap();
    assert_eq!(id_token, [O::EcdsaP256Sha256]);
    let ceiling = JwsPolicy::default().with_min_rsa_bits(4096).unwrap();
    let (_, id_token) =
        resolve_jws_policies(Some(&ceiling), None, &[O::RsaSsaPkcs1V15Sha256], false).unwrap();
    assert_eq!(id_token, [O::RsaSsaPkcs1V15Sha256]);
}

/// The verifier gets each algorithm of a policy under its own name: a
/// mix-up would verify ID tokens under an algorithm nobody asked for.
#[test]
fn each_algorithm_of_a_policy_reaches_the_verifier_under_its_own_name() {
    for algorithm in every_algorithm() {
        let jose = serde_json::to_value(&algorithm).expect("a JOSE name");
        let pin = pin(&[serde_json::from_value(jose).expect("the same name")]);
        let (_, named) = resolve_jws_policies(Some(&pin), None, &every_algorithm(), false).unwrap();
        assert_eq!(named, [algorithm]);
    }
}
