//! The unit tests of `policy.rs`: the presets, the constructors' refusals
//! and the narrowing rules.

use super::*;
use Algorithm::*;

/// The algorithms of `policy`, in its order.
fn listed(policy: &JwsPolicy) -> Vec<Algorithm> {
    policy.algorithms().collect()
}

#[test]
fn the_default_policy_holds_rsa_pss_and_the_two_nist_curves_but_not_eddsa() {
    let policy = JwsPolicy::default();
    assert_eq!(
        listed(&policy),
        [RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384]
    );
    assert!(!policy.allows(EdDSA));
    assert_eq!(policy.min_rsa_bits(), 2048);
}

#[test]
fn cnsa_transition_holds_the_sha384_and_stronger_algorithms_with_a_3072_bit_floor() {
    let policy = JwsPolicy::cnsa_transition();
    assert_eq!(listed(&policy), [RS384, RS512, PS384, PS512, ES384]);
    assert!(!policy.allows(ES256));
    assert!(!policy.allows(RS256));
    assert_eq!(policy.min_rsa_bits(), 3072);
}

#[test]
fn fapi2_holds_the_three_algorithms_fapi_permits() {
    let policy = JwsPolicy::fapi2();
    assert_eq!(listed(&policy), [PS256, ES256, EdDSA]);
    assert_eq!(policy.min_rsa_bits(), 2048);
}

#[test]
fn an_empty_set_is_refused() {
    assert_eq!(JwsPolicy::new([]), Err(JwsPolicyError::Empty));
}

#[test]
fn a_symmetric_algorithm_is_refused_even_beside_asymmetric_ones() {
    for symmetric in [HS256, HS384, HS512] {
        assert_eq!(
            JwsPolicy::new([RS256, symmetric]),
            Err(JwsPolicyError::NotAsymmetric(symmetric))
        );
    }
}

#[test]
fn a_new_policy_has_the_2048_bit_floor_and_only_what_it_names() {
    let policy = JwsPolicy::new([EdDSA, ES256, ES256]).expect("asymmetric");
    assert_eq!(listed(&policy), [ES256, EdDSA]);
    assert_eq!(policy.min_rsa_bits(), MIN_RSA_BITS);
}

#[test]
fn a_floor_under_2048_or_above_8192_bits_is_refused() {
    let policy = JwsPolicy::default();
    assert_eq!(
        policy.with_min_rsa_bits(2047),
        Err(JwsPolicyError::RsaFloorTooLow(2047))
    );
    assert_eq!(
        policy.with_min_rsa_bits(1024),
        Err(JwsPolicyError::RsaFloorTooLow(1024))
    );
    assert_eq!(
        policy.with_min_rsa_bits(8193),
        Err(JwsPolicyError::RsaFloorTooHigh(8193))
    );
    assert_eq!(
        policy.with_min_rsa_bits(8192).map(|p| p.min_rsa_bits()),
        Ok(8192)
    );
    assert_eq!(
        JwsPolicy::cnsa_transition()
            .with_min_rsa_bits(2048)
            .map(|p| p.min_rsa_bits()),
        Ok(2048),
        "a floor may be lowered to the least, by name"
    );
}

#[test]
fn restrict_to_keeps_only_the_named_algorithms_and_the_floor() {
    let policy = JwsPolicy::cnsa_transition()
        .restrict_to([PS384, ES256, HS256])
        .expect("PS384 is shared");
    assert_eq!(listed(&policy), [PS384]);
    assert_eq!(policy.min_rsa_bits(), 3072);
}

#[test]
fn restricting_to_nothing_the_policy_holds_is_refused() {
    assert_eq!(
        JwsPolicy::fapi2().restrict_to([RS256, HS256]),
        Err(JwsPolicyError::NoCommonAlgorithm)
    );
    assert_eq!(
        JwsPolicy::fapi2().restrict_to([]),
        Err(JwsPolicyError::NoCommonAlgorithm)
    );
}

#[test]
fn intersect_keeps_the_shared_algorithms_under_the_higher_floor() {
    let narrow = JwsPolicy::default()
        .with_min_rsa_bits(4096)
        .expect("in range");
    let both = JwsPolicy::fapi2().intersect(&narrow).expect("PS256, ES256");
    assert_eq!(listed(&both), [PS256, ES256]);
    assert_eq!(both.min_rsa_bits(), 4096);
    assert_eq!(narrow.intersect(&JwsPolicy::fapi2()), Ok(both));
}

#[test]
fn disjoint_policies_do_not_intersect() {
    let rsa = JwsPolicy::new([RS256]).expect("asymmetric");
    let ed = JwsPolicy::new([EdDSA]).expect("asymmetric");
    assert_eq!(rsa.intersect(&ed), Err(JwsPolicyError::NoCommonAlgorithm));
}

#[test]
fn a_policy_never_allows_a_symmetric_algorithm() {
    for policy in [
        JwsPolicy::default(),
        JwsPolicy::cnsa_transition(),
        JwsPolicy::fapi2(),
    ] {
        for symmetric in [HS256, HS384, HS512] {
            assert!(!policy.allows(symmetric), "{policy:?} allows {symmetric:?}");
        }
    }
}

#[test]
fn every_algorithm_a_policy_can_hold_has_its_own_bit() {
    let mut seen = 0u16;
    for algorithm in ALGORITHMS {
        let b = bit(algorithm);
        assert_eq!(b.count_ones(), 1, "{algorithm:?}");
        assert_eq!(seen & b, 0, "{algorithm:?} shares a bit");
        seen |= b;
    }
}

#[test]
fn display_lists_the_algorithms_and_the_floor() {
    assert_eq!(
        JwsPolicy::fapi2().to_string(),
        "PS256, ES256, EdDSA (RSA keys of at least 2048 bits)"
    );
}

#[test]
fn the_modulus_length_does_not_count_leading_zero_bytes() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut n = vec![0u8; 300];
    n[44] = 0x80;
    assert_eq!(rsa_modulus_bits(&URL_SAFE_NO_PAD.encode(&n)), Some(2048));
    n[44] = 0x01;
    assert_eq!(rsa_modulus_bits(&URL_SAFE_NO_PAD.encode(&n)), Some(2041));
    assert_eq!(rsa_modulus_bits(""), Some(0));
    assert_eq!(rsa_modulus_bits("not base64url!"), None);
}

#[test]
fn a_policy_is_stored_as_its_algorithm_names_and_floor_and_reads_back() {
    let policy = JwsPolicy::new([EdDSA, PS256])
        .unwrap()
        .with_min_rsa_bits(3072)
        .unwrap();
    let stored = serde_json::to_value(policy).unwrap();
    assert_eq!(
        stored,
        serde_json::json!({ "algorithms": ["PS256", "EdDSA"], "min_rsa_bits": 3072 })
    );
    assert_eq!(serde_json::from_value::<JwsPolicy>(stored).unwrap(), policy);
}

#[test]
fn a_stored_policy_without_a_floor_reads_with_the_2048_bit_one() {
    let read: JwsPolicy =
        serde_json::from_value(serde_json::json!({ "algorithms": ["ES256"] })).unwrap();
    assert_eq!(read, JwsPolicy::new([ES256]).unwrap());
}

#[test]
fn a_stored_policy_a_constructor_refuses_does_not_read() {
    for (stored, refused) in [
        (
            serde_json::json!({ "algorithms": [] }),
            JwsPolicyError::Empty,
        ),
        (
            serde_json::json!({ "algorithms": ["RS256", "HS256"] }),
            JwsPolicyError::NotAsymmetric(HS256),
        ),
        (
            serde_json::json!({ "algorithms": ["RS256"], "min_rsa_bits": 1024 }),
            JwsPolicyError::RsaFloorTooLow(1024),
        ),
        (
            serde_json::json!({ "algorithms": ["RS256"], "min_rsa_bits": 16384 }),
            JwsPolicyError::RsaFloorTooHigh(16384),
        ),
    ] {
        let error = serde_json::from_value::<JwsPolicy>(stored.clone()).unwrap_err();
        assert_eq!(error.to_string(), refused.to_string(), "{stored}");
    }
}

/// A list that names an algorithm twice, as a joined configuration may,
/// names it: a repetition never takes it out again.
#[test]
fn an_algorithm_named_twice_is_held_once() {
    let twice = [Algorithm::PS256, Algorithm::ES256, Algorithm::PS256];
    let held = vec![Algorithm::PS256, Algorithm::ES256];
    assert_eq!(listed(&JwsPolicy::new(twice).unwrap()), held);
    assert_eq!(
        listed(&JwsPolicy::fapi2().restrict_to(twice).unwrap()),
        held
    );
}

#[test]
fn debug_shows_the_algorithms_and_the_floor() {
    let policy = JwsPolicy::new([Algorithm::ES384]).unwrap();
    assert_eq!(
        format!("{policy:?}"),
        "JwsPolicy { algorithms: [ES384], min_rsa_bits: 2048 }"
    );
}
