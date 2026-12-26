//! Each requirement of [`PasswordRules`] on its own, the defaults a stored
//! row without the newer fields reads, and the texts of the refusals.

use super::*;

/// No requirement but the one the test switches on.
const NONE: PasswordRules = PasswordRules {
    min_length: 0,
    require_uppercase: false,
    require_lowercase: false,
    require_digit: false,
    require_special: false,
    history_count: 0,
    breached_check: false,
};

#[test]
fn each_requirement_asks_for_its_own_class_and_no_other() {
    let cases = [
        (
            PasswordRules {
                require_uppercase: true,
                ..NONE
            },
            "A",
            "a1!Å",
        ),
        (
            PasswordRules {
                require_lowercase: true,
                ..NONE
            },
            "a",
            "A1!å",
        ),
        (
            PasswordRules {
                require_digit: true,
                ..NONE
            },
            "1",
            "Aa!٣",
        ),
        (
            PasswordRules {
                require_special: true,
                ..NONE
            },
            "!",
            "Aa1å",
        ),
    ];
    for (rules, holds, lacks) in cases {
        assert!(rules.accepts(holds), "{holds:?} under {rules:?}");
        assert!(!rules.accepts(lacks), "{lacks:?} under {rules:?}");
        assert!(NONE.accepts(lacks), "{lacks:?} with nothing required");
    }
}

/// The length is counted in characters, and the bound in bytes.
#[test]
fn the_length_is_in_characters_and_the_bound_in_bytes() {
    let rules = PasswordRules {
        min_length: 3,
        ..NONE
    };
    assert!(rules.accepts("åäö"));
    assert!(!rules.accepts("åä"));
    assert!(NONE.accepts(&"x".repeat(MAX_PASSWORD_BYTES)));
    assert!(!NONE.accepts(&"x".repeat(MAX_PASSWORD_BYTES + 1)));
}

/// A row stored before the history and the breach check existed reads the
/// defaults, so the tenant it belongs to is not exempted from either.
#[test]
fn a_row_without_the_newer_fields_reads_their_defaults() {
    let row = serde_json::json!({
        "min_length": 12,
        "require_uppercase": true,
        "require_lowercase": true,
        "require_digit": true,
        "require_special": false,
    });
    let rules: PasswordRules = serde_json::from_value(row).expect("an older row");
    assert_eq!(rules, PasswordRules::default());
}

#[test]
fn each_refusal_says_what_was_wrong() {
    for (text, says) in [
        (Argon2CostError::BelowFloor.to_string(), "19 MiB floor"),
        (Argon2CostError::Invalid.to_string(), "not a valid"),
        (PasswordVerifyError::Malformed.to_string(), "PHC string"),
        (PasswordVerifyError::Mismatch.to_string(), "does not match"),
    ] {
        assert!(text.contains(says), "{text:?} lacks {says:?}");
    }
}
