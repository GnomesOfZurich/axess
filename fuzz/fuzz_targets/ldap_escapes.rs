// Fuzz the escaping of a name into an LDAP distinguished name and a search
// filter, `ldap_dn_escape`, `ldap_filter_escape` and `expand_group_filter`:
// the sign-in name a stranger types becomes part of both.
//
// Invariant: a reader of RFC 4514 strings, written here, finds in
// `uid=<escaped>,dc=example` one relative name whose value is the text that
// was escaped, byte for byte, and then the suffix of the template; so no text
// ends its component, adds one or changes the suffix. A reader of RFC 4515
// filters finds in `(member=<escaped>)` one assertion with that value, no
// wildcard and no other parenthesis. A template that is expanded holds each
// value where its placeholder stood, and a value that looks like a
// placeholder is left as text.
//
// The escapes are private to `axess-factors`; their file is compiled into
// this target, so the LDAP client is not built for it.
//
// The input's first line is the sign-in name and the rest the bind name.
#![no_main]

use libfuzzer_sys::fuzz_target;

#[path = "../../axess-factors/src/ldap/escape.rs"]
mod escape;
use escape::{expand_group_filter, ldap_dn_escape, ldap_filter_escape};

/// The byte two hex digits at the start of `text` spell.
fn hex_pair(text: &[u8]) -> Option<u8> {
    let digits = text.get(..2)?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// The attribute value at the start of `text`, after RFC 4514 section 3, and
/// what follows it from its separator on. `None` for a character that must be
/// escaped and is not.
fn attribute_value(text: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut value = Vec::new();
    let mut at = 0;
    // Whether the last character stands as it is, not in an escape: a space
    // there is dropped by a reader.
    let mut bare_space = false;
    while let Some(&byte) = text.get(at) {
        match byte {
            b',' | b'+' => break,
            b'\\' => {
                let next = *text.get(at + 1)?;
                if let Some(escaped) = hex_pair(&text[at + 1..]) {
                    value.push(escaped);
                    at += 3;
                } else if b" \"#+,;<=>\\".contains(&next) {
                    value.push(next);
                    at += 2;
                } else {
                    return None;
                }
                bare_space = false;
                continue;
            }
            b'"' | b';' | b'<' | b'>' | 0 => return None,
            b' ' | b'#' if at == 0 => return None,
            _ => value.push(byte),
        }
        bare_space = byte == b' ';
        at += 1;
    }
    (!bare_space).then_some((value, &text[at..]))
}

/// The one assertion value of `(member=<value>)`, after RFC 4515 section 3.
fn assertion_value(filter: &str) -> Option<Vec<u8>> {
    let inner = filter.strip_prefix("(member=")?.strip_suffix(')')?;
    let mut bytes = inner.as_bytes();
    let mut value = Vec::new();
    while let [byte, rest @ ..] = bytes {
        match byte {
            b'\\' => {
                value.push(hex_pair(rest)?);
                bytes = &rest[2..];
                continue;
            }
            b'(' | b')' | b'*' | 0 => return None,
            byte => value.push(*byte),
        }
        bytes = rest;
    }
    Some(value)
}

fuzz_target!(|data: &str| {
    let (user, bind_dn) = data.split_once('\n').unwrap_or((data, ""));
    for text in [user, bind_dn] {
        const SUFFIX: &str = ",dc=example";
        let name = format!("{}{SUFFIX}", ldap_dn_escape(text));
        let (value, rest) = attribute_value(name.as_bytes())
            .unwrap_or_else(|| panic!("{text:?} as {name:?} is no distinguished name"));
        assert_eq!(value, text.as_bytes(), "{name:?}");
        assert_eq!(rest, SUFFIX.as_bytes(), "{name:?}");

        let filter = format!("(member={})", ldap_filter_escape(text));
        let value = assertion_value(&filter)
            .unwrap_or_else(|| panic!("{text:?} as {filter:?} is no assertion"));
        assert_eq!(value, text.as_bytes(), "{filter:?}");
    }

    let (dn, uid) = (ldap_filter_escape(bind_dn), ldap_filter_escape(user));
    assert_eq!(
        expand_group_filter("{(|(m={dn})(u={user})(m={dn}{other}))", bind_dn, user),
        format!("{{(|(m={dn})(u={uid})(m={dn}{{other}}))"),
    );
});
