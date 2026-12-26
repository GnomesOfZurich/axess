//! `OAUTH_PROVISIONING` accepts the two policies and nothing else: a typo
//! must not silently turn on creating users. `OAUTH_EMAIL_VERIFICATION` is
//! held to the same.

use axess_example_oauth::provisioning::{EmailVerification, Provisioning};

#[test]
fn the_two_policies_parse_and_unset_is_linked_only() {
    assert_eq!(
        Provisioning::from_setting(None),
        Ok(Provisioning::LinkedOnly)
    );
    assert_eq!(
        Provisioning::from_setting(Some("just-in-time")),
        Ok(Provisioning::JustInTime)
    );
    assert_eq!(
        Provisioning::from_setting(Some("linked-only")),
        Ok(Provisioning::LinkedOnly)
    );
}

#[test]
fn an_unknown_value_is_refused() {
    for typo in ["linked_only", "Linked-Only", "linkedonly", "", "off"] {
        assert!(
            Provisioning::from_setting(Some(typo)).is_err(),
            "{typo:?} was accepted"
        );
    }
}

/// A value the environment holds but cannot read as text is a setting that
/// was given and is wrong, not one that was never given: it must not fall
/// back to creating users.
#[test]
fn an_unreadable_value_is_refused_and_an_unset_one_is_not() {
    use std::env::VarError;
    assert_eq!(
        Provisioning::from_env(Err(VarError::NotPresent)),
        Ok(Provisioning::LinkedOnly)
    );
    assert_eq!(
        Provisioning::from_env(Ok("linked-only".to_string())),
        Ok(Provisioning::LinkedOnly)
    );
    assert!(
        Provisioning::from_env(Err(VarError::NotUnicode(std::ffi::OsString::from("x")))).is_err()
    );
}

/// Only the exact `not-required` lets an address nobody verified create a
/// user: unset is `required`, and a typo or a value that is not text stops
/// the start.
#[test]
fn the_email_setting_is_required_unless_it_is_turned_off_by_name() {
    use std::env::VarError;
    for (value, wanted) in [
        (None, EmailVerification::Required),
        (Some("required"), EmailVerification::Required),
        (Some("not-required"), EmailVerification::NotRequired),
    ] {
        assert_eq!(EmailVerification::from_setting(value), Ok(wanted));
    }
    for typo in ["not_required", "Not-Required", "notrequired", "", "off"] {
        assert!(
            EmailVerification::from_setting(Some(typo)).is_err(),
            "{typo:?} was accepted"
        );
    }
    assert_eq!(
        EmailVerification::from_env(Err(VarError::NotPresent)),
        Ok(EmailVerification::Required)
    );
    assert!(
        EmailVerification::from_env(Err(VarError::NotUnicode(std::ffi::OsString::from("x"))))
            .is_err()
    );
}

/// An unset `OAUTH_ID_TOKEN_ALGS` pins the registered default instead of
/// accepting every algorithm the provider advertises, and a name that is not
/// an asymmetric signature algorithm the provider verifies stops the start
/// instead of being dropped.
#[test]
fn the_id_token_policy_defaults_to_rs256_and_refuses_a_name_it_cannot_verify() {
    use axess::federation::oauth::JwsPolicy;
    use axess_example_oauth::app::id_token_policy_from_setting as policy;
    use jsonwebtoken::Algorithm;
    let rs256 = JwsPolicy::new([Algorithm::RS256]).expect("asymmetric");
    assert_eq!(policy(None), Ok(rs256));
    assert_eq!(policy(Some("")), Ok(rs256));
    assert_eq!(policy(Some(" , ")), Ok(rs256));
    assert_eq!(
        policy(Some("ES256, PS256")),
        Ok(JwsPolicy::new([Algorithm::ES256, Algorithm::PS256]).expect("asymmetric"))
    );
    for refused in ["HS256", "none", "ES521", "RS256,HS256"] {
        let err = policy(Some(refused)).expect_err(refused);
        assert!(err.contains("OAUTH_ID_TOKEN_ALGS"), "{err}");
    }
}

/// `ES512` and `ES256K` are registered JOSE algorithms the provider cannot
/// verify: the refusal says so instead of denying that they exist.
#[test]
fn a_registered_algorithm_the_provider_cannot_verify_is_named_as_such() {
    use axess_example_oauth::app::id_token_policy_from_setting as policy;
    for unverifiable in ["ES512", "ES256K"] {
        let err = policy(Some(unverifiable)).expect_err(unverifiable);
        assert!(
            err.contains("not an asymmetric signature algorithm the provider verifies"),
            "{err}"
        );
    }
}
