//! Input validation helpers for Axess forms and factor flows.
//!
//! Provides reusable checks for passwords, OTP codes, email/URL formats,
//! tenant names, and locale identifiers.
//!
//! The format checks ([`is_valid_email`], [`is_valid_language_code`],
//! [`is_valid_url_format`], [`is_valid_name`]) are written by hand, without a
//! regular expression engine. The crate's tests and a fuzz target hold
//! each to a reference regular expression, and each answers as that
//! expression does, with two exceptions: an email address is ASCII (the
//! expression's Unicode case folding also takes the long s, `\u{17F}`, and
//! the Kelvin sign, `\u{212A}`, for `s` and `k`), and a name character is
//! judged by the Unicode tables of the Rust standard library and of
//! `unicode-normalization`, so a letter a later Unicode release assigns is
//! a letter.

/// Validate a password against simple complexity rules.
pub fn is_valid_password(
    password: &str,
    min_length: usize,
    require_upper: bool,
    require_lower: bool,
    require_digit: bool,
    require_special: bool,
) -> bool {
    // The check lives with the password rules, which also gate hashing a new
    // password: a longer one accepted here would be a password its owner can
    // never log in with.
    axess_factors::PasswordRules {
        min_length,
        require_uppercase: require_upper,
        require_lowercase: require_lower,
        require_digit,
        require_special,
        history_count: 0,
        breached_check: true,
    }
    .accepts(password)
}

/// Validate a password against a tenant's [`PasswordRules`](crate::authn::factor::PasswordRules):
/// the minimum length and each complexity requirement the rules switch on.
/// History reuse (`history_count`) needs the stored hashes and is checked by
/// the service, not here.
pub fn meets_password_rules(password: &str, rules: &crate::authn::factor::PasswordRules) -> bool {
    is_valid_password(
        password,
        rules.min_length,
        rules.require_uppercase,
        rules.require_lowercase,
        rules.require_digit,
        rules.require_special,
    )
}

/// Basic validation of email addresses (not fully RFC 5322 compliant): at
/// most 254 bytes; a local part of ASCII letters and digits and
/// ``.!#$%&'*+/=?^_`{|}~-``; one `@`; a domain of one or more labels, each 1
/// to 63 ASCII letters, digits and hyphens that neither starts nor ends
/// with a hyphen. Letters in either case.
pub fn is_valid_email(email: &str) -> bool {
    if email.len() > 254 {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && local.bytes().all(is_email_local_byte) && is_host_name(domain, 1)
}

/// A byte the local part of an address may hold: an ASCII letter or digit,
/// or one of ``.!#$%&'*+/=?^_`{|}~-``.
fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&b)
}

/// Whether `host` is at least `min_labels` labels joined by `.`, each 1 to
/// 63 ASCII letters, digits and hyphens with a letter or digit at both ends.
fn is_host_name(host: &str, min_labels: usize) -> bool {
    host.split('.').count() >= min_labels
        && host.split('.').all(|label| {
            let label = label.as_bytes();
            (1..=63).contains(&label.len())
                && label
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
                && label.first().is_some_and(u8::is_ascii_alphanumeric)
                && label.last().is_some_and(u8::is_ascii_alphanumeric)
        })
}

/// ISO 639-1 (2 lowercase letters) or IETF BCP 47 (e.g., `"en-US"`) language code.
pub fn is_valid_language_code(code: &str) -> bool {
    match *code.as_bytes() {
        [a, b] => a.is_ascii_lowercase() && b.is_ascii_lowercase(),
        [a, b, b'-', c, d] => {
            a.is_ascii_lowercase()
                && b.is_ascii_lowercase()
                && c.is_ascii_uppercase()
                && d.is_ascii_uppercase()
        }
        _ => false,
    }
}

/// ISO 3166-1 alpha-2 or alpha-3 country code (e.g., `"US"`, `"CHE"`).
pub fn is_valid_country_code(code: &str) -> bool {
    let len = code.len();
    (len == 2 || len == 3) && code.chars().all(|c| c.is_ascii_uppercase())
}

/// Validate URL format (max 2048 bytes, surrounding whitespace included;
/// the whitespace is then ignored):
/// `http://` or `https://`, in lower case; a host name of at least two
/// labels, each 1 to 63 ASCII letters, digits and hyphens that neither
/// starts nor ends with a hyphen; an optional port of 1 to 5 digits; then
/// nothing, or a path, query or fragment (starting `/`, `?` or `#`) with
/// no whitespace in it.
pub fn is_valid_url_format(url: &str) -> bool {
    if url.len() > 2048 {
        return false;
    }
    let url = url.trim();
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let host_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
        .unwrap_or(rest.len());
    let (host, rest) = rest.split_at(host_end);
    if !is_host_name(host, 2) {
        return false;
    }
    let rest = match rest.strip_prefix(':') {
        Some(port_on) => {
            let digits = port_on
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(port_on.len());
            if !(1..=5).contains(&digits) {
                return false;
            }
            &port_on[digits..]
        }
        None => rest,
    };
    (rest.is_empty() || rest.starts_with(['/', '?', '#'])) && !rest.contains(char::is_whitespace)
}

/// Validate entity names: 2 to 128 characters, each a Unicode letter, mark
/// or number (general categories L, M and N), a space, or one of `.`, `_`,
/// `'` and `-`.
///
/// The categories are read from the Rust standard library
/// (`char::is_alphabetic`, `char::is_numeric`) and from
/// `unicode-normalization` (`is_combining_mark`, general category M), so a
/// name spelled with combining marks, as a decomposed (NFD) accent is, is a
/// name. The symbols Unicode counts as alphabetic, the circled and squared
/// Latin letters, are not letters here.
pub fn is_valid_name(name: &str) -> bool {
    (2..=128).contains(&name.chars().take(129).count()) && name.chars().all(is_name_char)
}

/// A character a name may hold: see [`is_valid_name`].
fn is_name_char(c: char) -> bool {
    matches!(c, ' ' | '.' | '_' | '\'' | '-')
        || c.is_numeric()
        || unicode_normalization::char::is_combining_mark(c)
        || (c.is_alphabetic() && !is_alphabetic_symbol(c))
}

/// The characters Unicode counts as alphabetic (`Other_Alphabetic`) that are
/// symbols by general category (So): the circled, squared, negative circled
/// and negative squared Latin letters.
fn is_alphabetic_symbol(c: char) -> bool {
    matches!(c,
        '\u{24B6}'..='\u{24E9}'
        | '\u{1F130}'..='\u{1F149}'
        | '\u{1F150}'..='\u{1F169}'
        | '\u{1F170}'..='\u{1F189}'
    )
}

/// Validate a numeric OTP code string (all digits, exact expected length).
pub fn is_valid_otp_code(code: &str, length: u8) -> bool {
    code.len() == length as usize && code.chars().all(|c| c.is_ascii_digit())
}

// ── Security boundary limits ────────────────────────────────────────────────
//
// Hard limits enforced inside the library to prevent CPU/memory DoS even if the
// application layer omits its own validation. These are safety nets; applications
// should still validate earlier for better UX (meaningful error messages).

/// Maximum password length accepted before Argon2 hashing (bytes).
///
/// Argon2 technically accepts up to 4 GiB, but hashing even a few MB is a CPU DoS.
/// 1024 bytes covers any realistic password (including passphrase generators).
/// Defined beside the password rules in `axess-factors`.
pub use axess_factors::MAX_PASSWORD_BYTES;

/// Maximum OTP code length accepted before hash verification (bytes).
///
/// Real OTP codes are 4 to 8 digits. 64 bytes allows some margin for whitespace
/// and alternate formats while preventing Argon2 DoS via multi-MB "codes."
pub const MAX_OTP_CODE_BYTES: usize = 64;

/// Maximum length of a login/signup identifier (bytes).
///
/// Covers email addresses (RFC 5321: 254 chars) and UUIDs. Prevents
/// oversized database queries and log-line inflation.
pub const MAX_IDENTIFIER_BYTES: usize = 256;

/// Maximum length of a user display name (bytes).
pub const MAX_DISPLAY_NAME_BYTES: usize = 256;

/// Maximum length of an OAuth authorization code or state parameter (bytes).
///
/// OAuth 2.0 does not specify a max, but real IdPs return < 2 KiB.
pub const MAX_OAUTH_PARAM_BYTES: usize = 4096;

/// Returns `true` if the string contains only printable characters (no control
/// characters except space). Rejects null bytes, tabs, newlines, etc.
pub fn is_printable(s: &str) -> bool {
    s.chars()
        .all(|c| c == ' ' || (!c.is_control() && c != '\u{FEFF}'))
}

/// Whether `c` is an invisible format character (Unicode general category
/// Cf: zero width space, bidirectional controls, soft hyphen, word joiner,
/// the Arabic and Syriac number and end-of-ayah marks, the Kaithi number
/// signs, the Egyptian hieroglyph and shorthand format controls, the
/// musical beam and tie controls, the language and tag characters) or a
/// noncharacter. None of them has any business in a login identifier, and
/// each makes two identifiers look the same on screen while comparing
/// different. The zero width non-joiner and joiner, U+200C and U+200D, are
/// not in this list; an identifier refuses them all the same, as one of the
/// classes of [`escapes`](axess_identity::log_text::escapes) (see
/// [`is_acceptable_identifier`]).
///
/// The list is the whole of Cf in Unicode 16.0 (170 code points) less the
/// two joiners; `validation_tests` checks it against the category's ranges,
/// so a Unicode release that adds a format character is a test change here.
fn is_invisible_format_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061C}'
        | '\u{06DD}'
        | '\u{070F}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08E2}'
        | '\u{180E}'
        | '\u{200B}'
        | '\u{200E}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FEFF}'
        | '\u{FFF9}'..='\u{FFFB}'
        | '\u{110BD}'
        | '\u{110CD}'
        | '\u{13430}'..='\u{1343F}'
        | '\u{1BCA0}'..='\u{1BCA3}'
        | '\u{1D173}'..='\u{1D17A}'
        | '\u{E0001}'
        | '\u{E0020}'..='\u{E007F}'
        | '\u{FDD0}'..='\u{FDEF}'
    ) || (u32::from(c) & 0xFFFE) == 0xFFFE
}

/// Whether `c` is drawn as nothing although it is no format character: the
/// rest of Unicode's `Default_Ignorable_Code_Point` beside
/// [`is_invisible_format_char`] and the joiners. The combining grapheme
/// joiner, the Hangul fillers, two Khmer vowels, the Mongolian and the other
/// variation selectors, and the code points Unicode reserves for more of the
/// kind.
fn is_ignorable_mark(c: char) -> bool {
    matches!(c,
        '\u{034F}'
        | '\u{115F}'..='\u{1160}'
        | '\u{17B4}'..='\u{17B5}'
        | '\u{180B}'..='\u{180D}'
        | '\u{180F}'
        | '\u{2065}'
        | '\u{3164}'
        | '\u{FE00}'..='\u{FE0F}'
        | '\u{FFA0}'
        | '\u{FFF0}'..='\u{FFF8}'
        | '\u{E0000}'
        | '\u{E0002}'..='\u{E001F}'
        | '\u{E0080}'..='\u{E0FFF}'
    )
}

/// The identifier as a person reads it, for keying things by it: Unicode
/// NFKC, without invisible format characters and noncharacters (see
/// [`is_acceptable_identifier`]), the zero width joiners or the other
/// characters drawn as nothing (variation selectors and the like), lowercased
/// and trimmed. `None` when nothing is left.
///
/// `alice@x.com`, `ALICE@x.com\u{200B}` and ` Alice@X.COM ` are one key.
/// Used by the login rate limiter and the password reset cooldown, so a
/// variant spelling cannot evade a limit or earn a second token; never for
/// storing or matching an identifier, where the typed form stands (signup
/// refuses the forms this folds away).
pub fn normalise_identifier(raw: &str) -> Option<String> {
    use unicode_normalization::UnicodeNormalization as _;
    let invisible = |c: &char| {
        is_invisible_format_char(*c)
            || is_ignorable_mark(*c)
            || matches!(c, '\u{200C}' | '\u{200D}')
    };
    // Strip first: an invisible character between a base letter and its
    // accent keeps NFKC from composing them. Strip again after, in case
    // compatibility decomposition produced one.
    let folded: String = raw
        .chars()
        .filter(|c| !invisible(c))
        .collect::<String>()
        .nfkc()
        .filter(|c| !invisible(c))
        .collect::<String>()
        .to_lowercase();
    let trimmed = folded.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Whether a login identifier is acceptable: printable, free of invisible
/// format characters and noncharacters, free of every character the one
/// log-text predicate escapes
/// ([`escapes`](axess_identity::log_text::escapes): control characters, the
/// line and paragraph separators, bidirectional controls, zero-width
/// characters, the byte order mark, the Hangul fillers), and already in
/// Unicode normalisation form C. Checked at signup and by
/// [`User::validate`](crate::authn::types::User::validate), so a row
/// created by any path, or read back from a store, is held to the same
/// terms.
///
/// The escaped classes are refused rather than escaped: an identifier is
/// what two accounts are told apart by, and a character that is drawn as
/// nothing or reorders what is drawn makes two of them look the same. The
/// zero width joiners included, though some scripts spell them into words:
/// an identifier that needs one is refused, the safe side of a name that
/// can be made to read as another.
///
/// `admin` and `admin\u{200B}` are different strings to a store and the
/// same name to a person; so are a composed `\u{00E9}` and an `e` followed
/// by a combining accent. Rather than rewrite what the caller typed (the
/// stored identifier would then differ from what they will type at login),
/// signup refuses a non-NFC identifier, and the application normalises
/// input to NFC at its edge (browsers send NFC for typed text).
///
/// Unicode's variation selectors and a few other marks are drawn as nothing
/// too. A new identifier that holds one is refused
/// ([`is_acceptable_new_identifier`]); this rule, which stored rows are held
/// to as well, passes them, so that an account an earlier release created
/// still signs in.
pub fn is_acceptable_identifier(identifier: &str) -> bool {
    is_printable(identifier)
        && !identifier.chars().any(axess_identity::log_text::escapes)
        && !identifier.chars().any(is_invisible_format_char)
        && unicode_normalization::is_nfc(identifier)
}

/// Whether an identifier may be given to a new account: everything
/// [`is_acceptable_identifier`] requires, and in addition no surrounding
/// whitespace, no whitespace other than the ASCII space (a no-break space
/// reads as a space), no variation selector or other mark that is drawn as
/// nothing, and already in Unicode normalisation form KC (a fullwidth or
/// ligature spelling is the same name as its plain one).
///
/// Used where an identifier is created (signup, `User::new`). It is not used
/// when a stored row is read back
/// ([`User::validate`](crate::authn::types::User::validate) keeps the looser
/// rule), so an account created under an earlier rule is never locked out.
pub fn is_acceptable_new_identifier(identifier: &str) -> bool {
    use unicode_normalization::UnicodeNormalization as _;
    is_acceptable_identifier(identifier)
        && identifier == identifier.trim()
        && !identifier.chars().any(|c| c.is_whitespace() && c != ' ')
        && !identifier.chars().any(is_ignorable_mark)
        && identifier.nfkc().eq(identifier.chars())
}

/// Constant-time comparison of two secret byte slices.
///
/// Use this for all comparisons of secrets (HMAC tags, CSRF tokens, session
/// fingerprints, OTP codes, etc.) to prevent timing side-channels. Returns
/// `true` if both slices have equal length and identical contents.
pub fn compare_secrets(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

#[cfg(test)]
mod validation_tests;
