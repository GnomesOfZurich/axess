//! What a person is told a password needs.

use super::PasswordRules;

fn rules(min_length: usize, classes: [bool; 4]) -> PasswordRules {
    let [upper, lower, digit, special] = classes;
    PasswordRules {
        min_length,
        require_uppercase: upper,
        require_lowercase: lower,
        require_digit: digit,
        require_special: special,
        ..PasswordRules::default()
    }
}

#[test]
fn the_text_names_each_rule_that_is_on_and_no_other() {
    for (rules, text) in [
        (
            PasswordRules::default(),
            "at least 12 characters, with an upper-case letter, a lower-case letter and a digit",
        ),
        (rules(15, [false; 4]), "at least 15 characters"),
        (rules(1, [false; 4]), "at least 1 character"),
        (
            rules(8, [false, false, true, false]),
            "at least 8 characters, with a digit",
        ),
        (
            rules(8, [true; 4]),
            "at least 8 characters, with an upper-case letter, a lower-case letter, a digit \
             and a symbol",
        ),
    ] {
        assert_eq!(rules.to_string(), text);
    }
}
