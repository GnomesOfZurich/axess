// Fuzz the hand-written format helpers of `axess_core::validation`
// (`is_valid_email`, `is_valid_language_code`, `is_valid_url_format`,
// `is_valid_name`) against the regular expressions they were written as,
// run by `regex` here and nowhere in the library.
//
// Each helper must answer as its pattern does, with the two exceptions the
// module states: an email address is ASCII (the pattern's Unicode case
// folding also took the long s and the Kelvin sign for `s` and `k`), and a
// name holding a character the oracle's Unicode release does not assign is
// judged by the library's later tables, so it is not compared.
//
// Each input is tried as it stands and inside the shapes that reach the
// deeper parts of the patterns: a local part, a domain, a URL's host and
// its path, and a name that already has a letter.

#![no_main]

use std::sync::LazyLock;

use axess_core::validation::{
    is_valid_email, is_valid_language_code, is_valid_name, is_valid_url_format,
};
use libfuzzer_sys::fuzz_target;
use regex::Regex;

fn pattern(source: &str) -> Regex {
    Regex::new(source).expect("the pattern compiles")
}

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r#"(?i)^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"#,
    )
});
static LANGUAGE: LazyLock<Regex> = LazyLock::new(|| pattern(r#"^[a-z]{2}(-[A-Z]{2})?$"#));
static URL: LazyLock<Regex> = LazyLock::new(|| {
    pattern(
        r#"^(https?://)([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)(:[0-9]{1,5})?(/[^\s?#]*)?(\?[^\s#]*)?(\#[^\s]*)?$"#,
    )
});
static NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r#"^[\p{L}\p{M}\p{N} ._''\-]{2,128}$"#));
static UNASSIGNED: LazyLock<Regex> = LazyLock::new(|| pattern(r"\p{Cn}"));

fn check(text: &str) {
    let email = text.len() <= 254 && text.is_ascii() && EMAIL.is_match(text);
    assert_eq!(is_valid_email(text), email, "email {text:?}");
    let language = matches!(text.len(), 2 | 5) && LANGUAGE.is_match(text);
    assert_eq!(is_valid_language_code(text), language, "language {text:?}");
    let url = text.len() <= 2048 && URL.is_match(text.trim());
    assert_eq!(is_valid_url_format(text), url, "url {text:?}");
    if !UNASSIGNED.is_match(text) {
        assert_eq!(is_valid_name(text), NAME.is_match(text), "name {text:?}");
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        check(text);
        check(&format!("{text}@example.com"));
        check(&format!("alice@{text}"));
        check(&format!("https://{text}"));
        check(&format!("https://example.com/{text}"));
        check(&format!("a{text}"));
    }
});
