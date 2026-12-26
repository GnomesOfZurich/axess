//! The `at_hash` of an access token under the algorithms keyed by the client
//! secret, against the digests of "abc" in FIPS 180-4's examples: the left
//! half of each, base64url without padding.

use super::client_secret_at_hash;
use openidconnect::core::CoreJwsSigningAlgorithm as O;

#[test]
fn the_hash_is_the_left_half_of_the_algorithms_own_digest() {
    for (algorithm, expected) in [
        (O::HmacSha256, "ungWv48Bz-pBQUDeXa4iIw"),
        (O::HmacSha384, "ywB1P0WjXou1oD1pmsZQBycsMqsO3tFj"),
        (O::HmacSha512, "3a81oZNherrMQXNJriBBMRLm-k6JqX6iCp7u5ktV05o"),
    ] {
        let hash = client_secret_at_hash("abc", &algorithm).expect("a keyed algorithm");
        assert_eq!(hash.as_str(), expected, "{algorithm:?}");
    }
    assert!(client_secret_at_hash("abc", &O::RsaSsaPkcs1V15Sha256).is_none());
}

/// The example of OpenID Connect Core 1.0, appendix A.3.
#[test]
fn the_example_of_openid_connect_core_reads_the_same() {
    let hash = client_secret_at_hash(
        "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y",
        &O::HmacSha256,
    );
    assert_eq!(hash.expect("a hash").as_str(), "77QmUPtjPfzWtF2AnpK9RQ");
}
