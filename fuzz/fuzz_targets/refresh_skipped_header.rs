// Fuzz the reader of `Secure-Session-Skipped`, in which a browser says why
// it sent a request without its proof. Any client can send any value, and
// the reader cuts it up by hand.
//
// The target holds the reader to a statement of the contract written
// without its code, a walk over the characters that closes each parameter
// at a semicolon and each item at a comma outside a string, and reads a
// backslash in a string as the escape of what follows it. Every input is
// read as it stands, and as a list of fragments of the header, so that a
// short run reaches the items a mutation of bytes seldom spells.

#![no_main]

use axess_factors::key_proof::browser_draft::{SKIPPED_ID_PARAM, SkipReason};
use libfuzzer_sys::fuzz_target;

const IDENTIFIER: &str = "t.d";

const FRAGMENTS: [&str; 16] = [
    "unreachable",
    "server_error",
    "quota_exceeded",
    ";session_identifier=\"t.d\"",
    ";session_identifier=\"other\"",
    ";session_identifier=t.d",
    "session_identifier",
    "t.d",
    "\"",
    "\\",
    ",",
    ";",
    "=",
    " ",
    "x",
    "\u{e9}",
];

/// The items of `value` that are closed before a backslash that escapes
/// nothing or the end, each as its parts: the token, then the parameters.
fn items(value: &str) -> Vec<Vec<String>> {
    let mut items = Vec::new();
    let mut parts = vec![String::new()];
    let mut in_string = false;
    let mut escape = false;
    for letter in value.chars() {
        if std::mem::take(&mut escape) {
            if letter != '"' && letter != '\\' {
                return items;
            }
            parts
                .last_mut()
                .expect("an item has a part from the start")
                .push(letter);
            continue;
        }
        match (letter, in_string) {
            ('\\', false) => return items,
            (',', false) => items.push(std::mem::replace(&mut parts, vec![String::new()])),
            (';', false) => parts.push(String::new()),
            _ => {
                in_string ^= letter == '"';
                escape = letter == '\\';
                parts
                    .last_mut()
                    .expect("an item has a part from the start")
                    .push(letter);
            }
        }
    }
    if !in_string {
        items.push(parts);
    }
    items
}

fn expected(value: &str) -> Option<SkipReason> {
    let key = format!("{SKIPPED_ID_PARAM}=");
    let own = format!("{key}\"{IDENTIFIER}\"");
    let item = items(value).into_iter().find(|item| {
        item[1..]
            .iter()
            .map(|parameter| parameter.trim())
            .rfind(|parameter| parameter.starts_with(&key))
            .is_some_and(|parameter| parameter == own)
    })?;
    match item[0].trim() {
        "unreachable" => Some(SkipReason::Unreachable),
        "server_error" => Some(SkipReason::ServerError),
        "quota_exceeded" => Some(SkipReason::QuotaExceeded),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    let assembled: String = data
        .iter()
        .map(|byte| FRAGMENTS[usize::from(*byte) % FRAGMENTS.len()])
        .collect();
    let as_it_stands = std::str::from_utf8(data).ok();
    for value in [Some(assembled.as_str()), as_it_stands]
        .into_iter()
        .flatten()
    {
        assert_eq!(
            SkipReason::read(value, IDENTIFIER),
            expected(value),
            "{value:?}"
        );
    }
});
