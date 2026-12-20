//! The `session_layer` bench holds to the library code it models.
//!
//! The bench's stored-row decode and subkey derivation cases are written
//! out in the bench, because the code they model is crate-private: the
//! session codec's decode, the subkey derivation and the session format's
//! label are not reachable from a bench. Nothing would tie such a model to
//! its source, so a change to the library would leave the bench measuring a
//! form the stores no longer use. These checks read the sources as text,
//! comments left out, and fail when the model and the library part:
//!
//! - when the bench's derivation is not the library's, statement for
//!   statement, from the domain label through the finished key, or the
//!   library's domain label changes;
//! - when the session label changes, or the AAD stops being the label, a
//!   zero byte and the session's key, which the bench builds;
//! - when the library's derivation stops starting from a kept keyed state;
//! - when the codec reads the version before the full row again.

use std::path::Path;

fn source(path: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("failed to read {path}: {e}"))
}

/// The text between the first `open` after `from` and the next `close`.
fn between<'a>(text: &'a str, from: &str, open: &str, close: &str) -> &'a str {
    let start = text
        .find(from)
        .unwrap_or_else(|| panic!("`{from}` not found"));
    let rest = &text[start..];
    let begin = rest
        .find(open)
        .unwrap_or_else(|| panic!("`{open}` not found after `{from}`"))
        + open.len();
    let len = rest[begin..]
        .find(close)
        .unwrap_or_else(|| panic!("`{close}` not found after `{from}`"));
    &rest[begin..begin + len]
}

/// `body` without its line comments. The bodies read here hold no `//`
/// inside a literal.
fn code(body: &str) -> String {
    body.lines()
        .map(|line| line.find("//").map_or(line, |at| &line[..at]))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The statements of a function body, comments left out, each with its
/// whitespace collapsed to single spaces and without its closing `;`; the
/// tail expression is the last. A statement ends at a `;` that ends a line.
fn statements(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for line in code(body).lines() {
        current.push(' ');
        current.push_str(line);
        if line.trim_end().ends_with(';') {
            out.push(current.trim().trim_end_matches(';').to_owned());
            current.clear();
        }
    }
    out.push(current);
    out.into_iter()
        .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|s| !s.is_empty())
        .collect()
}

fn bench() -> String {
    source("benches/session_layer.rs")
}

fn library_domain() -> String {
    let subkey = source("src/session/crypto/subkey.rs");
    between(&subkey, "const DOMAIN: &[u8]", "b\"", "\";").to_owned()
}

fn library_label() -> String {
    let crypto = source("src/session/crypto.rs");
    between(
        &crypto,
        "pub(crate) const SESSION: Self = Self {",
        "label: b\"",
        "\"",
    )
    .to_owned()
}

#[test]
fn the_bench_derives_subkeys_under_the_library_domain() {
    let domain = library_domain();
    let expected = format!("mac.update(b\"{domain}\");");
    assert!(
        bench().contains(&expected),
        "the subkey derivation domain is now `{domain}`; benches/session_layer.rs \
         must derive under it (`{expected}`)"
    );
}

#[test]
fn the_bench_derives_a_subkey_statement_for_statement_as_the_library_does() {
    let subkey = source("src/session/crypto/subkey.rs");
    let hmac = source("src/session/hmac.rs");
    let finish = statements(between(&hmac, "pub(crate) fn finalize_key(", "{", "\n}\n"));
    let domain = format!("b\"{}\"", library_domain());
    let mut library = statements(between(&subkey, "pub(crate) fn derive(", "{", "\n}\n"));
    assert_eq!(
        library.first().map(String::as_str),
        Some("let mut mac = keyed.clone()"),
        "the subkey derivation no longer starts from a clone of the kept keyed \
         state; the bench's `derive` takes that clone as its argument"
    );
    library.remove(0);
    assert_eq!(
        library.last().map(String::as_str),
        Some("crate::session::hmac::finalize_key(mac)"),
        "the subkey derivation no longer finishes through `finalize_key`; the \
         bench's `derive` finishes as that function does"
    );
    library.pop();
    let expected: Vec<String> = library
        .iter()
        .map(|s| s.replace("DOMAIN", &domain))
        .chain(finish)
        .collect();
    let bench = bench();
    let modelled = statements(between(
        &bench,
        "fn derive(mut mac: HmacSha256",
        "{",
        "\n    }\n",
    ));
    assert_eq!(
        modelled, expected,
        "the `derive` of benches/session_layer.rs no longer takes the inputs \
         of the library's subkey derivation in its order, or no longer \
         finishes the key as the library does"
    );
}

#[test]
fn the_bench_binds_subkeys_to_the_library_session_label() {
    let label = library_label();
    let expected = format!("b\"{label}\\0\"");
    assert!(
        bench().contains(&expected),
        "the session format's label is now `{label}`; benches/session_layer.rs \
         must build the record's AAD from it (`{expected}`)"
    );
}

#[test]
fn the_bench_builds_the_aad_the_library_seals_a_session_row_under() {
    let crypto = source("src/session/crypto.rs");
    let aad = statements(between(
        &crypto,
        "pub(crate) fn aad(&self, row_id: &[u8]) -> Vec<u8>",
        "{",
        "\n    }\n",
    ));
    assert_eq!(
        aad[1..],
        [
            "aad.extend_from_slice(self.label)",
            "aad.push(0)",
            "aad.extend_from_slice(row_id)",
            "aad",
        ],
        "the AAD of a bound blob is no longer the label, a zero byte and the \
         row id; benches/session_layer.rs builds it so"
    );
    let codec = source("src/session/storage/session_codec.rs");
    let encode = code(between(&codec, "pub fn encode_bytes(", "{", "\n    }\n"));
    assert!(
        encode.contains("seal_bound(BoundFormat::SESSION, key.as_bytes(),"),
        "a session row is no longer sealed with the session's key as its row \
         id; benches/session_layer.rs builds the AAD from that key"
    );
    let expected = format!(
        "let mut aad = b\"{}\\0\".to_vec(); aad.extend_from_slice(session_key.as_bytes())",
        library_label()
    );
    let bench = bench();
    let built = statements(between(
        &bench,
        "fn bench_subkey_derivation(",
        "let salt = ",
        "c.bench_function(",
    ))
    .join("; ");
    assert!(
        built.contains(&expected),
        "benches/session_layer.rs no longer builds the AAD as the label, a \
         zero byte and the session's key (`{expected}`)"
    );
}

#[test]
fn the_library_decodes_a_stored_row_in_full_before_reading_its_version() {
    let codec = source("src/session/storage/session_codec.rs");
    let decode = code(between(&codec, "fn decode_payload(", "{", "\n    }\n"));
    let full = decode
        .find("rmp_serde::from_slice(plaintext)")
        .expect("decode_payload no longer decodes the row with rmp_serde");
    let version = decode
        .find("stored_version(plaintext)")
        .expect("decode_payload no longer reads the version alone on a failed decode");
    assert!(
        full < version,
        "decode_payload reads the version before the full row again; the \
         `stored_row_decode_*_once` cases of benches/session_layer.rs no \
         longer model it"
    );
}
