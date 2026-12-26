//! `validation_tests`: the unit tests of `validation.rs`, kept beside it per the
//! 200-line inline-test rule in AGENTS.md.

use super::*;

// ── is_valid_password ────────────────────────────────────────────────

/// Pin the length boundary `< min_length`. Discriminates `<`
/// against `==`, `>`, and `<=`.
#[test]
fn password_length_boundary_strict_less_than() {
    // Below minimum: rejected.
    assert!(!is_valid_password("ab", 3, false, false, false, false));
    // Exactly minimum: accepted (kills `<=` mutation).
    assert!(is_valid_password("abc", 3, false, false, false, false));
    // Above minimum: accepted.
    assert!(is_valid_password("abcd", 3, false, false, false, false));
    // Empty with min=1: rejected.
    assert!(!is_valid_password("", 1, false, false, false, false));
}

/// A fully-compliant password returns true (kills `-> false`).
#[test]
fn password_meeting_all_requirements_returns_true() {
    assert!(is_valid_password("Aa1!aaaa", 8, true, true, true, true));
}

/// Missing each individual requirement must reject. Pins
/// each of the four `&& !...any(...)` conjuncts independently;
/// kills both `&& → ||` and `delete !` mutations on each line.
#[test]
fn password_missing_any_required_class_rejects() {
    // Missing uppercase: reject.
    assert!(!is_valid_password("aaaa1!aa", 4, true, false, false, false));
    // Missing lowercase: reject.
    assert!(!is_valid_password("AAAA1!AA", 4, false, true, false, false));
    // Missing digit: reject.
    assert!(!is_valid_password("Aaaa!aaa", 4, false, false, true, false));
    // Missing special: reject.
    assert!(!is_valid_password("Aaaa1aaa", 4, false, false, false, true));
}

/// A single-class password where flags are off returns true
/// discriminates the `&&` short-circuit branches from the
/// "always reject if any class is missing" mutant.
#[test]
fn password_with_no_requirements_just_length_passes() {
    assert!(is_valid_password(
        "aaaaaaaaaa",
        5,
        false,
        false,
        false,
        false
    ));
}

// ── is_valid_email ───────────────────────────────────────────────────

/// Length cap. RFC 5321 ceiling is 254; 255 must reject.
/// Pins the `>` against `==`, `>=`, `<`. Constructs candidates with
/// valid email-shape characters at both `254` (must pass the length
/// guard) and `255` (must reject) so the boundary discriminates
/// every operator mutation.
#[test]
fn email_length_boundary_at_254() {
    // Sanity: a normal address passes.
    assert!(is_valid_email("alice@example.com"));

    // Exactly 254 bytes. Multi-label domain so each label stays
    // under the DNS 63-char limit. Layout:
    //   "abc@" + 63 + "." + 63 + "." + 63 + "." + 58 = 4+63+1+63+1+63+1+58 = 254.
    let at_254 = format!(
        "abc@{}.{}.{}.{}",
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(63),
        "e".repeat(58)
    );
    assert_eq!(at_254.len(), 254);
    assert!(
        is_valid_email(&at_254),
        "email of exactly 254 bytes must pass the length guard \
             (kills `> with ==` and `> with >=` mutations)"
    );

    // The same address with one more byte: every label is still within 63,
    // so only the cap refuses it.
    let at_255 = format!("{at_254}e");
    assert_eq!(at_255.len(), 255);
    assert!(
        !is_valid_email(&at_255),
        "email of 255 bytes must be rejected by the > 254 length guard"
    );
}

/// Malformed email rejected (kills `-> true` mutation).
#[test]
fn email_obvious_garbage_rejected() {
    assert!(!is_valid_email("not-an-email"));
    assert!(!is_valid_email("missing-at.example.com"));
    assert!(!is_valid_email("@no-local.com"));
}

// ── is_valid_language_code ────────────────────────────────────────────

/// Only lengths 2 (e.g. "en") and 5 (e.g. "en-US") are valid.
/// Pins both `!= 2` and `!= 5` against `==`, and the `&&` against `||`.
#[test]
fn language_code_length_boundaries() {
    // Exactly 2: ok.
    assert!(is_valid_language_code("en"));
    // Exactly 5: ok.
    assert!(is_valid_language_code("en-US"));
    // 3 chars: reject (kills `!= 2 → == 2` because the `&&` then evaluates `len == 2 && len != 5` which is false).
    assert!(!is_valid_language_code("eng"));
    // 4 chars: reject.
    assert!(!is_valid_language_code("enUS"));
    // 6 chars: reject.
    assert!(!is_valid_language_code("en-USA"));
    // 1 char: reject.
    assert!(!is_valid_language_code("e"));
}

/// A syntactically-correct length but malformed content is
/// rejected (kills `-> true` mutation that would bypass the regex).
#[test]
fn language_code_wrong_shape_rejected() {
    assert!(!is_valid_language_code("EN")); // upper-case primary
    assert!(!is_valid_language_code("en-us")); // lower-case region
    assert!(!is_valid_language_code("e1"));
}

// ── is_valid_country_code ─────────────────────────────────────────────

/// Only alpha-2 ("US") and alpha-3 ("USA") accepted.
/// Pins the `||` and both `==` operators against negations.
#[test]
fn country_code_length_branches() {
    assert!(is_valid_country_code("US"));
    assert!(is_valid_country_code("CHE"));
    assert!(!is_valid_country_code("U"));
    assert!(!is_valid_country_code("USAA"));
}

/// Lowercase rejected; pins the `&&` against `||` (which
/// would short-circuit and accept anything).
#[test]
fn country_code_lowercase_rejected() {
    assert!(!is_valid_country_code("us"));
    assert!(!is_valid_country_code("usa"));
    assert!(!is_valid_country_code("Us"));
}

// ── is_valid_url_format ───────────────────────────────────────────────

/// Length cap at 2048. Pins `>` against `==`, `<`, `>=`.
/// Build candidates at exactly `2048` (must pass the length guard
/// and the regex) and `2049` (must reject) so all four `>` mutants
/// flip an observable outcome.
#[test]
fn url_length_boundary_at_2048() {
    // Sanity: a normal URL passes.
    assert!(is_valid_url_format("https://example.com/path?x=1"));

    // Exactly 2048 bytes. The URL regex's path component accepts
    // any non-`?#`/non-whitespace bytes, so we pad the path with
    // `a`s once we have a valid scheme + domain prefix.
    //   "https://a.co/" = 13 bytes; pad with 2035 more = 2048.
    let at_2048 = format!("https://a.co/{}", "a".repeat(2048 - 13));
    assert_eq!(at_2048.len(), 2048);
    assert!(
        is_valid_url_format(&at_2048),
        "URL of exactly 2048 bytes must pass the length guard \
             (kills `> with ==` and `> with >=` mutations)"
    );

    // Exactly 2049 bytes; one over the cap.
    let at_2049 = format!("https://a.co/{}", "a".repeat(2049 - 13));
    assert_eq!(at_2049.len(), 2049);
    assert!(
        !is_valid_url_format(&at_2049),
        "URL of 2049 bytes must be rejected by the > 2048 length guard"
    );
}

/// An obviously invalid URL is rejected (kills `-> true`).
#[test]
fn url_obvious_garbage_rejected() {
    assert!(!is_valid_url_format("not a url"));
    assert!(!is_valid_url_format("ftp://example.com")); // scheme not http/https
    assert!(!is_valid_url_format("https://"));
}

// ── is_valid_name ─────────────────────────────────────────────────────

/// Positive + negative cases pin both body-replacement
/// mutations.
#[test]
fn name_positive_and_negative_cases() {
    assert!(is_valid_name("Alice Liddell"));
    assert!(is_valid_name("Mc'Donald"));
    assert!(!is_valid_name("a")); // too short (<2)
    assert!(!is_valid_name("A".repeat(129).as_str())); // too long (>128)
    assert!(!is_valid_name("Alice<script>")); // invalid char
}

// ── is_valid_otp_code ─────────────────────────────────────────────────

/// Pin both length match (`==`) and digit-only branches.
/// Discriminates `==` against `!=` and `&&` against `||`.
#[test]
fn otp_length_and_digit_only() {
    // Correct: length 6, all digits.
    assert!(is_valid_otp_code("123456", 6));
    // Wrong length (5): reject.
    assert!(!is_valid_otp_code("12345", 6));
    // Wrong length (7): reject.
    assert!(!is_valid_otp_code("1234567", 6));
    // Right length, contains a letter: reject.
    assert!(!is_valid_otp_code("12345a", 6));
    // Right length, contains whitespace: reject.
    assert!(!is_valid_otp_code("12345 ", 6));
    // Empty with length 0: accepted (degenerate but defined).
    assert!(is_valid_otp_code("", 0));
}

// ── compare_secrets ───────────────────────────────────────────────────

/// Equal slices return true; unequal return false. Pins
/// both `-> true` and `-> false` mutations.
#[test]
fn compare_secrets_equal_and_unequal() {
    let a: &[u8] = b"some-secret-value";
    let b: &[u8] = b"some-secret-value";
    let c: &[u8] = b"other-secret-val!";
    assert!(compare_secrets(a, b));
    assert!(!compare_secrets(a, c));
}

/// Length mismatch returns false (the `subtle::ConstantTimeEq`
/// implementation pads-and-compares, but a `-> true` mutation would
/// still leak through this test).
#[test]
fn compare_secrets_length_mismatch_is_false() {
    assert!(!compare_secrets(b"short", b"shorter"));
    assert!(!compare_secrets(b"", b"non-empty"));
}

/// Empty-to-empty comparison is true (true byte-equality).
#[test]
fn compare_secrets_empty_pair_is_true() {
    assert!(compare_secrets(b"", b""));
}

// ── is_printable ──────────────────────────────────────────────────────

/// Cover both arms of the `c == ' ' || (!c.is_control() && c != '\u{FEFF}')`
/// disjunction and every byte category:
/// - Space passes via the explicit `' '` arm (kills `==` → `!=` on space).
/// - Printable ASCII / Unicode letters pass via the second conjunct.
/// - Control characters (`\0`, `\t`, `\n`, DEL) reject via `!c.is_control()`
///   (kills `delete !` on `is_control`).
/// - U+FEFF (BOM) rejects via the `!= '\u{FEFF}'` clause (kills `!=` → `==`).
/// - Empty string returns true (vacuous `.all`); kills `-> false` body.
#[test]
fn is_printable_distinguishes_printable_and_control_chars() {
    assert!(is_printable("hello world"));
    assert!(is_printable("café"));
    assert!(is_printable(" "));
    assert!(is_printable(""));

    assert!(!is_printable("a\0b"));
    assert!(!is_printable("a\tb"));
    assert!(!is_printable("line\n"));
    assert!(!is_printable("\u{7F}"));
    assert!(!is_printable("\u{FEFF}"));
    assert!(
        !is_printable("text\u{FEFF}with-bom"),
        "an embedded BOM must reject (kills `!= → ==` on BOM)"
    );
}

/// The minimum counts characters, not UTF-8 bytes: five two-byte letters
/// are ten bytes but still only five characters.
#[test]
fn min_length_counts_characters_not_bytes() {
    assert!(!is_valid_password("äöüéè", 8, false, false, false, false));
    assert!(is_valid_password("äöüéèàçñ", 8, false, false, false, false));
}

// ── identifiers: invisible characters and normalisation ──────────

#[test]
fn identifiers_with_invisible_format_characters_are_refused() {
    assert!(is_acceptable_identifier("admin"));
    assert!(
        !is_acceptable_identifier("admin\u{200B}"),
        "zero width space"
    );
    assert!(!is_acceptable_identifier("ad\u{202E}min"), "bidi override");
    assert!(!is_acceptable_identifier("admin\u{FEFF}"));
    assert!(!is_acceptable_identifier("admin\u{FDD0}"), "noncharacter");
    // The joiners too, though some scripts spell them into ordinary words:
    // they are among the classes the log-text predicate escapes, and an
    // identifier refuses every one of those.
    assert!(!is_acceptable_identifier(
        "\u{0645}\u{06CC}\u{200C}\u{062E}\u{0648}\u{0627}\u{0647}"
    ));
    assert!(
        !is_acceptable_identifier("ad\u{200D}min"),
        "zero width joiner"
    );
}

#[test]
fn identifiers_must_be_in_nfc() {
    assert!(is_acceptable_identifier("caf\u{00E9}"));
    assert!(!is_acceptable_identifier("cafe\u{0301}"), "decomposed form");
}

#[test]
fn a_password_over_the_hashing_limit_is_refused_by_the_rules() {
    let long = "a".repeat(MAX_PASSWORD_BYTES + 1);
    assert!(!is_valid_password(&long, 3, false, false, false, false));
    let at_limit = "a".repeat(MAX_PASSWORD_BYTES);
    assert!(is_valid_password(&at_limit, 3, false, false, false, false));
}

/// One key for every spelling a person reads as the same identifier, and
/// nothing left of an identifier that was only invisible characters.
#[test]
fn normalise_identifier_folds_case_invisibles_and_whitespace() {
    let key = normalise_identifier("alice@x.com");
    assert_eq!(key.as_deref(), Some("alice@x.com"));
    for variant in [
        "ALICE@x.com\u{200B}",
        " Alice@X.COM ",
        "alice\u{FEFF}@x.com",
        "ali\u{200D}ce@x.com",
        "\u{FF41}lice@x.com",
    ] {
        assert_eq!(normalise_identifier(variant), key, "{variant:?}");
    }
    assert_eq!(normalise_identifier("\u{200B} \u{FEFF}"), None);
    assert_ne!(
        normalise_identifier("alice@x.com"),
        normalise_identifier("alicia@x.com")
    );
}

/// Every code point of Unicode general category Cf (Unicode 16.0, 170 code
/// points), as ranges. The validator refuses every one: the zero width
/// non-joiner and joiner (U+200C, U+200D) as characters the log-text
/// predicate escapes, the rest as invisible format characters.
const UNICODE_CF_RANGES: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

#[test]
fn every_format_character_is_refused_in_an_identifier() {
    let mut seen = 0;
    let mut accepted = Vec::new();
    for &(lo, hi) in UNICODE_CF_RANGES {
        for cp in lo..=hi {
            let c = char::from_u32(cp).expect("a scalar value");
            seen += 1;
            if is_acceptable_identifier(&format!("ab{c}cd")) {
                accepted.push(format!("U+{cp:04X}"));
            }
        }
    }
    assert_eq!(
        seen, 170,
        "the Cf table above must list all of Unicode 16.0"
    );
    assert!(
        accepted.is_empty(),
        "format characters accepted in an identifier: {}",
        accepted.join(", ")
    );
}

/// A zero width space between a base letter and its combining accent must
/// not keep the two from composing: both spellings are one key.
#[test]
fn an_invisible_character_does_not_split_a_name_into_two_keys() {
    let key = normalise_identifier("caf\u{00E9}@x.com");
    for variant in [
        "cafe\u{200B}\u{0301}@x.com",
        "cafe\u{0301}@x.com",
        "cafe\u{00AD}\u{0301}@x.com",
        "cafe\u{200D}\u{0301}@x.com",
    ] {
        assert_eq!(normalise_identifier(variant), key, "{variant:?}");
    }
}

/// A new account's identifier has no surrounding whitespace, no whitespace
/// but the ASCII space, and is NFKC-stable; the looser read-back rule still
/// accepts what earlier versions let in.
#[test]
fn a_new_identifier_is_held_to_the_stricter_rule() {
    assert!(is_acceptable_new_identifier("admin"));
    assert!(is_acceptable_new_identifier("anna maria"));
    assert!(is_acceptable_new_identifier("caf\u{00E9}"));
    for bad in [
        "admin ",
        " admin",
        "admin\u{00A0}",
        "ad\u{00A0}min",
        "ad\tmin",
        "ad\u{3000}min",
        "\u{FF41}dmin",
        "\u{FB01}le",
        "admin\u{200B}",
    ] {
        assert!(!is_acceptable_new_identifier(bad), "{bad:?}");
    }
    // Read-back keeps accepting the looser forms.
    assert!(is_acceptable_identifier("admin "));
    assert!(is_acceptable_identifier("admin\u{00A0}"));
}

// ── The patterns the format helpers were written as ───────────────────
//
// `is_valid_email`, `is_valid_language_code`, `is_valid_url_format` and
// `is_valid_name` were regular expressions. They are hand-written now, and
// the patterns stay here, run by `regex`, as the oracle each one is held to
// (`fuzz/fuzz_targets/validation_predicates.rs` holds them to it on
// generated input). Where a helper answers otherwise, the difference is a
// stated rule: an email address is ASCII, and a character a later Unicode
// release than the oracle's assigns is judged by the later release.

/// The four patterns, as they were written.
const EMAIL_PATTERN: &str = r#"(?i)^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"#;
const LANGUAGE_PATTERN: &str = r#"^[a-z]{2}(-[A-Z]{2})?$"#;
const URL_PATTERN: &str = r#"^(https?://)([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)+)(:[0-9]{1,5})?(/[^\s?#]*)?(\?[^\s#]*)?(\#[^\s]*)?$"#;
const NAME_PATTERN: &str = r#"^[\p{L}\p{M}\p{N} ._''\-]{2,128}$"#;

fn pattern(source: &str) -> regex::Regex {
    regex::Regex::new(source).unwrap()
}

/// The answer each helper gave as a pattern, with the stated rules applied.
struct Oracle {
    email: regex::Regex,
    language: regex::Regex,
    url: regex::Regex,
    name: regex::Regex,
    /// A character no Unicode release up to the oracle's assigns.
    unassigned: regex::Regex,
}

impl Oracle {
    fn new() -> Self {
        Self {
            email: pattern(EMAIL_PATTERN),
            language: pattern(LANGUAGE_PATTERN),
            url: pattern(URL_PATTERN),
            name: pattern(NAME_PATTERN),
            unassigned: pattern(r"\p{Cn}"),
        }
    }

    /// The pattern's case folding also matched `\u{17F}` (long s) and
    /// `\u{212A}` (Kelvin sign) for `s` and `k`; an address is ASCII.
    fn email(&self, s: &str) -> bool {
        s.len() <= 254 && s.is_ascii() && self.email.is_match(s)
    }

    fn language(&self, s: &str) -> bool {
        matches!(s.len(), 2 | 5) && self.language.is_match(s)
    }

    fn url(&self, s: &str) -> bool {
        s.len() <= 2048 && self.url.is_match(s.trim())
    }

    /// `None` where the text holds a character the oracle's Unicode does
    /// not assign: the helper judges it by its own, later, tables.
    fn name(&self, s: &str) -> Option<bool> {
        (!self.unassigned.is_match(s)).then(|| self.name.is_match(s))
    }
}

/// Inputs at each edge of the four patterns: case folding, label lengths
/// and ends, ports, whitespace of every kind, the end of the text, and
/// names spelled with combining marks, in other scripts, and with symbols
/// Unicode counts as alphabetic.
fn seeded_corpus() -> Vec<String> {
    let mut corpus: Vec<String> = [
        "alice@example.com",
        "Alice@Example.COM",
        "a.b-c+d@sub.example.co",
        "!#$%&'*+/=?^_`{|}~-@x",
        "\u{17F}@example.com",
        "alice@\u{212A}.example",
        "alice@example.com\n",
        "alice@example.com.",
        "alice@.example.com",
        "alice@-example.com",
        "alice@example-.com",
        "alice@exa_mple.com",
        "alice@@example.com",
        "@example.com",
        "alice@",
        "al ice@example.com",
        "\u{e9}@example.com",
        "en",
        "en-US",
        "EN",
        "en-us",
        "en_US",
        "e\u{301}",
        "en-U\u{301}",
        "https://example.com",
        "http://a.b",
        "HTTPS://example.com",
        "https://localhost",
        "https://example.com:443/a?b=c#d",
        "https://example.com:65535",
        "https://example.com:123456",
        "https://example.com:",
        "https://example.com:8a",
        "https://example.com/a b",
        "https://example.com/a\u{3000}b",
        "https://example.com/a\u{85}b",
        "https://example.com/\u{a0}",
        " https://example.com/ ",
        "\u{2028}https://example.com\u{2029}",
        "https://example.com?q#f?#",
        "https://example.com#",
        "https://example.com/a#b c",
        "https://ex--ample.com",
        "https://-example.com",
        "https://example.com.",
        "https://.example.com",
        "https://exa mple.com",
        "https://example.com@evil.example",
        "https://example.com\\x",
        "https://\u{e9}xample.com",
        "Alice Liddell",
        "Mc'Donald",
        "Zo\u{eb} \u{c5}str\u{f6}m",
        "Zoe\u{308} A\u{30a}stro\u{308}m",
        "e\u{301}",
        "\u{301}\u{301}",
        "\u{20dd}\u{20dd}",
        "\u{900}\u{903}",
        "\u{915}\u{94d}\u{937}",
        "\u{5d0}\u{5b8}",
        "\u{4e2d}\u{6587}",
        "\u{2160}\u{2161}",
        "\u{bd}\u{bc}",
        "\u{24b6}\u{24b7}",
        "\u{1f130}\u{1f131}",
        "\u{345}\u{345}",
        "a\u{200d}b",
        "a\tb",
        "a\u{a0}b",
        "ab\n",
        "a<b>",
        "a",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    corpus.push(format!("a@{}.com", "b".repeat(63)));
    corpus.push(format!("a@{}.com", "b".repeat(64)));
    corpus.push(format!("https://{}.com", "b".repeat(63)));
    corpus.push(format!("https://{}.com", "b".repeat(64)));
    corpus.push("n".repeat(128));
    corpus.push("n".repeat(129));
    corpus.push("\u{e9}".repeat(128));
    corpus.push("e\u{301}".repeat(64));
    corpus.push("e\u{301}".repeat(65));
    corpus
}

#[test]
fn each_format_helper_agrees_with_its_pattern_on_the_seeded_corpus() {
    let oracle = Oracle::new();
    for input in seeded_corpus() {
        assert_eq!(
            is_valid_email(&input),
            oracle.email(&input),
            "email {input:?}"
        );
        assert_eq!(
            is_valid_language_code(&input),
            oracle.language(&input),
            "language {input:?}"
        );
        assert_eq!(
            is_valid_url_format(&input),
            oracle.url(&input),
            "url {input:?}"
        );
        if let Some(expected) = oracle.name(&input) {
            assert_eq!(is_valid_name(&input), expected, "name {input:?}");
        }
    }
}

/// Every character in the local part, in a domain label, and in a URL's
/// path: the classes the email and URL patterns are built from.
#[test]
fn the_email_and_url_helpers_agree_with_their_patterns_on_every_character() {
    let oracle = Oracle::new();
    for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
        let local = format!("{c}@example.com");
        assert_eq!(is_valid_email(&local), oracle.email(&local), "{local:?}");
        let label = format!("a@x{c}y.example");
        assert_eq!(is_valid_email(&label), oracle.email(&label), "{label:?}");
        let path = format!("https://example.com/{c}");
        assert_eq!(is_valid_url_format(&path), oracle.url(&path), "{path:?}");
    }
}

/// Every character in a name: a letter, a mark or a number by general
/// category, or one of the five punctuation characters, and nothing else.
#[test]
fn the_name_helper_agrees_with_its_pattern_on_every_assigned_character() {
    let oracle = Oracle::new();
    for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
        let name = format!("a{c}");
        if let Some(expected) = oracle.name(&name) {
            assert_eq!(
                is_valid_name(&name),
                expected,
                "{c:?} U+{:04X}",
                u32::from(c)
            );
        }
    }
}

/// The email helper reads ASCII letters in either case and no other
/// letters: the pattern's Unicode case folding also took the long s and
/// the Kelvin sign for `s` and `k`.
#[test]
fn an_email_address_is_ascii_whatever_the_case_folding() {
    assert!(is_valid_email("sk@example.com"));
    assert!(is_valid_email("SK@EXAMPLE.COM"));
    assert!(!is_valid_email("\u{17F}k@example.com"));
    assert!(!is_valid_email("s\u{212A}@example.com"));
    assert!(!is_valid_email("sk@\u{212A}.example"));
}

/// A name spelled with combining marks, as a decomposed (NFD) form spells
/// an accented letter, is a name; a circled letter is a symbol.
#[test]
fn a_name_takes_combining_marks_and_refuses_circled_letters() {
    assert!(is_valid_name("Zoe\u{308} A\u{30a}stro\u{308}m"));
    assert!(is_valid_name("e\u{301}"));
    assert!(is_valid_name("\u{915}\u{94d}\u{937}"));
    assert!(!is_valid_name("\u{24b6}\u{24b7}"));
    assert!(!is_valid_name("\u{1f130}\u{1f131}"));
}

/// A variation selector and the combining grapheme joiner are drawn as
/// nothing, so an identifier holding one reads as another account's.
#[test]
fn a_mark_drawn_as_nothing_is_refused_in_an_identifier() {
    for c in ['\u{034F}', '\u{17B4}', '\u{180B}', '\u{FE0F}', '\u{E0100}'] {
        let identifier = format!("admin{c}");
        assert!(
            !is_acceptable_new_identifier(&identifier),
            "U+{:04X}",
            u32::from(c)
        );
        assert_eq!(
            normalise_identifier(&identifier).as_deref(),
            Some("admin"),
            "U+{:04X}",
            u32::from(c)
        );
        assert!(
            is_acceptable_identifier(&identifier),
            "a stored account keeps signing in: U+{:04X}",
            u32::from(c)
        );
    }
}

/// A region is two capitals, both of them: one capital beside a small letter
/// is not a region, whichever of the two it is, and neither is a code whose
/// language is in capitals.
#[test]
fn a_language_region_needs_both_letters_in_upper_case() {
    assert!(is_valid_language_code("en-US"));
    for code in ["en-uS", "en-Us", "EN-US", "eN-US", "En-US"] {
        assert!(!is_valid_language_code(code), "{code}");
    }
}

/// The last two code points of every plane are noncharacters: an identifier
/// holding one is refused, and the limiter's key does not keep one, so a
/// spelling with one in it is not a key of its own.
#[test]
fn the_two_last_code_points_of_every_plane_are_refused_and_folded_away() {
    for plane in 0..=0x10u32 {
        for low in [0xFFFEu32, 0xFFFF] {
            let c = char::from_u32((plane << 16) | low).expect("a scalar value");
            let identifier = format!("ali{c}ce@example.org");
            assert!(
                !is_acceptable_identifier(&identifier),
                "U+{:04X}",
                u32::from(c)
            );
            assert_eq!(
                normalise_identifier(&identifier).as_deref(),
                Some("alice@example.org"),
                "U+{:04X}",
                u32::from(c)
            );
        }
    }
}
