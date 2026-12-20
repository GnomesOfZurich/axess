//! Calls every helper of `axess_core::validation` in a build of `axess-core`
//! with no feature on, and exits non-zero naming each helper that answered
//! wrongly or panicked. The manifest says why this is a crate of its own.

use axess_core::authn::factor::PasswordRules;
use axess_core::validation;
use std::panic;
use std::process::ExitCode;

/// A helper called on one value, and the answer it must give.
struct Case {
    name: &'static str,
    check: fn() -> bool,
    expected: bool,
}

/// The default rules with a special character required as well.
fn rules() -> PasswordRules {
    PasswordRules {
        require_special: true,
        ..PasswordRules::default()
    }
}

/// Each helper with a value it accepts and a value it refuses.
fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "is_valid_password accepts",
            check: || validation::is_valid_password("Correct-Horse-9", 12, true, true, true, true),
            expected: true,
        },
        Case {
            name: "is_valid_password refuses",
            check: || validation::is_valid_password("Short-9", 12, true, true, true, true),
            expected: false,
        },
        Case {
            name: "meets_password_rules accepts",
            check: || validation::meets_password_rules("Correct-Horse-9", &rules()),
            expected: true,
        },
        Case {
            name: "meets_password_rules refuses",
            check: || validation::meets_password_rules("CorrectHorse99", &rules()),
            expected: false,
        },
        Case {
            name: "is_valid_email accepts",
            check: || validation::is_valid_email("alice@example.com"),
            expected: true,
        },
        Case {
            name: "is_valid_email accepts either case",
            check: || validation::is_valid_email("Alice@Example.COM"),
            expected: true,
        },
        Case {
            name: "is_valid_email refuses",
            check: || validation::is_valid_email("alice at example.com"),
            expected: false,
        },
        Case {
            name: "is_valid_language_code accepts",
            check: || validation::is_valid_language_code("en-US"),
            expected: true,
        },
        Case {
            name: "is_valid_language_code refuses",
            check: || validation::is_valid_language_code("EN"),
            expected: false,
        },
        Case {
            name: "is_valid_country_code accepts",
            check: || validation::is_valid_country_code("CHE"),
            expected: true,
        },
        Case {
            name: "is_valid_country_code refuses",
            check: || validation::is_valid_country_code("ch"),
            expected: false,
        },
        Case {
            name: "is_valid_url_format accepts",
            check: || validation::is_valid_url_format("https://example.com/a?b=c"),
            expected: true,
        },
        Case {
            name: "is_valid_url_format refuses",
            check: || validation::is_valid_url_format("ftp://example.com/"),
            expected: false,
        },
        Case {
            name: "is_valid_name accepts letters of any script",
            check: || validation::is_valid_name("Zo\u{eb} \u{c5}str\u{f6}m"),
            expected: true,
        },
        Case {
            name: "is_valid_name accepts letters spelled with combining marks",
            check: || validation::is_valid_name("Zoe\u{308} A\u{30a}stro\u{308}m"),
            expected: true,
        },
        Case {
            name: "is_valid_name refuses",
            check: || validation::is_valid_name("a<b>"),
            expected: false,
        },
        Case {
            name: "is_valid_otp_code accepts",
            check: || validation::is_valid_otp_code("123456", 6),
            expected: true,
        },
        Case {
            name: "is_valid_otp_code refuses",
            check: || validation::is_valid_otp_code("12345a", 6),
            expected: false,
        },
        Case {
            name: "is_printable accepts",
            check: || validation::is_printable("alice bob"),
            expected: true,
        },
        Case {
            name: "is_printable refuses",
            check: || validation::is_printable("alice\nbob"),
            expected: false,
        },
        Case {
            name: "normalise_identifier folds",
            check: || {
                validation::normalise_identifier(" Alice@X.COM\u{200b} ").as_deref()
                    == Some("alice@x.com")
            },
            expected: true,
        },
        Case {
            name: "normalise_identifier leaves nothing of invisible text",
            check: || validation::normalise_identifier("\u{200b} ").is_some(),
            expected: false,
        },
        Case {
            name: "is_acceptable_identifier accepts",
            check: || validation::is_acceptable_identifier("alice@example.com"),
            expected: true,
        },
        Case {
            name: "is_acceptable_identifier refuses",
            check: || validation::is_acceptable_identifier("admin\u{200b}"),
            expected: false,
        },
        Case {
            name: "is_acceptable_new_identifier accepts",
            check: || validation::is_acceptable_new_identifier("alice@example.com"),
            expected: true,
        },
        Case {
            name: "is_acceptable_new_identifier refuses",
            check: || validation::is_acceptable_new_identifier(" alice@example.com"),
            expected: false,
        },
        Case {
            name: "compare_secrets accepts",
            check: || validation::compare_secrets(b"secret", b"secret"),
            expected: true,
        },
        Case {
            name: "compare_secrets refuses",
            check: || validation::compare_secrets(b"secret", b"secreT"),
            expected: false,
        },
    ]
}

fn main() -> ExitCode {
    let cases = cases();
    let mut wrong = Vec::new();
    for case in &cases {
        match panic::catch_unwind(case.check) {
            Ok(answer) if answer == case.expected => {}
            Ok(answer) => wrong.push(format!(
                "{}: answered {answer}, not {}",
                case.name, case.expected
            )),
            Err(_) => wrong.push(format!("{}: panicked", case.name)),
        }
    }
    if wrong.is_empty() {
        println!(
            "validation helpers: {} cases, each answered as expected",
            cases.len()
        );
        return ExitCode::SUCCESS;
    }
    for line in &wrong {
        eprintln!("{line}");
    }
    eprintln!(
        "validation helpers: {} of {} cases wrong",
        wrong.len(),
        cases.len()
    );
    ExitCode::FAILURE
}
