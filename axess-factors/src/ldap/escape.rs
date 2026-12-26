//! The escaping of a value put into a distinguished name or a search filter,
//! in a file of its own so that the fuzz target that holds it to an
//! independent reader (`fuzz/fuzz_targets/ldap_escapes.rs`) builds it without
//! the LDAP client.

/// Expand `{dn}` and `{user}` in a group filter template in one pass, so a
/// placeholder-looking text inside a substituted value is left alone.
pub(crate) fn expand_group_filter(template: &str, bind_dn: &str, identifier: &str) -> String {
    let dn = ldap_filter_escape(bind_dn);
    let user = ldap_filter_escape(identifier);
    let mut out = String::with_capacity(template.len() + dn.len());
    let mut rest = template;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(t) = tail.strip_prefix("{dn}") {
            out.push_str(&dn);
            rest = t;
        } else if let Some(t) = tail.strip_prefix("{user}") {
            out.push_str(&user);
            rest = t;
        } else {
            out.push('{');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

/// Escape a string for safe substitution into an LDAP Distinguished Name
/// per RFC 4514 section 2.4.
///
/// Escapes: NUL (as `\00`), the DN special characters `" + ,; < > \`, plus
/// `#` at the start of the string and space at the start or end. Other
/// control characters are hex-escaped. Everything else, including interior
/// spaces and non-ASCII letters, passes through unchanged: a DN is a
/// string of Unicode characters, and escaping those would name a different
/// entry than the user's.
///
/// Safe for both DN templates (`uid={user},ou=…`) and UPN templates
/// (`{user}@corp.example.com`).
pub(crate) fn ldap_dn_escape(input: &str) -> String {
    let len = input.chars().count();
    let mut out = String::with_capacity(input.len());
    for (i, ch) in input.chars().enumerate() {
        match ch {
            '\0' => out.push_str("\\00"),
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '#' if i == 0 => out.push_str("\\#"),
            ' ' if i == 0 || i + 1 == len => out.push_str("\\ "),
            c if c.is_control() => {
                let mut buf = [0u8; 4];
                for byte in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("\\{byte:02x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Escape a string for safe inclusion in an LDAP search filter per RFC 4515.
///
/// Escapes all bytes outside the printable ASCII range (0x20..=0x7E) plus the
/// four filter-special characters (`*`, `(`, `)`, `\`). Each escaped byte is
/// written as `\XX` where XX is the two-digit hex value.
pub(crate) fn ldap_filter_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            // Printable ASCII excluding filter-special characters.
            0x20..=0x7E if byte != b'*' && byte != b'(' && byte != b')' && byte != b'\\' => {
                out.push(byte as char);
            }
            // Everything else: control chars, high-bit bytes, and filter specials.
            _ => {
                out.push_str(&format!("\\{byte:02x}"));
            }
        }
    }
    out
}
