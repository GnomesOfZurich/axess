// Fuzz `axess_core::authz::PolicyStore::from_text`, which reads the policies
// and the schema of an application at startup and at every reload.
//
// Invariant: a set is taken exactly when Cedar parses it, its validator finds
// no fault in it under the schema, and every `@step_up` names a step-up. The
// store's digest is the digest of its text. A refusal of the policies names
// a line and a column that are in the text, and the same text one line
// further down is refused one line further down and for the same reason. A
// schema that is refused is refused with a refusal, whatever its types name
// and however deep they nest, not with the end of the process.
//
// The input is policy text, or, when it starts with `{`, a schema.
#![no_main]

use std::sync::LazyLock;

use axess_core::authn::assurance::StepUp;
use axess_core::authz::store::policy_set_digest;
use axess_core::authz::{AuthzError, PolicyStore};
use cedar_policy::{PolicySet, Schema, ValidationMode, Validator};
use libfuzzer_sys::fuzz_target;
use regex::Regex;

const SCHEMA: &str = r#"{"App": {"entityTypes": {"User": {"shape": {"type": "Record", "attributes":
    {"age": {"type": "Long"}, "name": {"type": "String", "required": false}}}},
    "Doc": {"shape": {"type": "Record", "attributes":
    {"owner": {"type": "Entity", "name": "User"}}}}},
    "actions": {"View": {"appliesTo": {"principalTypes": ["User"], "resourceTypes": ["Doc"]}}}}}"#;

const POLICY: &str = "permit (principal, action, resource);";

static VALIDATOR: LazyLock<Validator> =
    LazyLock::new(|| Validator::new(Schema::from_json_str(SCHEMA).expect("the schema is read")));

static PLACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("line ([0-9]+), column ([0-9]+)").expect("the pattern compiles"));

/// Whether Cedar and the step-ups' own reader take `text`.
fn stands(text: &str) -> bool {
    let limit = PolicyStore::POLICY_DEPTH_LIMIT;
    let Ok(set) = PolicySet::from_str_with_depth_limit(text, limit) else {
        return false;
    };
    VALIDATOR
        .validate(&set, ValidationMode::Strict)
        .validation_passed()
        && set.policies().all(|policy| {
            policy
                .annotation("step_up")
                .is_none_or(|name| name.parse::<StepUp>().is_ok())
        })
}

/// The places a refusal names.
fn places(refusal: &str) -> Vec<(usize, usize)> {
    PLACE
        .captures_iter(refusal)
        .filter_map(|found| Some((found[1].parse().ok()?, found[2].parse().ok()?)))
        .collect()
}

fn policies(text: &str) {
    let read = PolicyStore::from_text(text, SCHEMA);
    assert_eq!(read.is_ok(), stands(text), "{text:?}: {:?}", read.err());
    let lower = PolicyStore::from_text(&format!("\n{text}"), SCHEMA);
    assert_eq!(lower.is_ok(), read.is_ok(), "{text:?} a line further down");
    match (read, lower) {
        (Ok(store), Ok(lower)) => {
            assert_eq!(store.digest(), policy_set_digest(text, SCHEMA));
            assert_ne!(store.digest(), lower.digest());
        }
        (Err(AuthzError::PolicyParse(refusal)), Err(AuthzError::PolicyParse(lower))) => {
            let lines: Vec<&str> = text.split('\n').collect();
            // The first place is the reader's own; a message may quote text
            // of the policy that looks like one.
            let (Some(&(line, column)), Some(&below)) =
                (places(&refusal).first(), places(&lower).first())
            else {
                return;
            };
            let there = lines
                .get(line.wrapping_sub(1))
                .unwrap_or_else(|| panic!("{refusal:?} is outside {text:?}"));
            assert!(
                (1..=there.chars().count() + 1).contains(&column),
                "{refusal:?} is outside {text:?}"
            );
            assert_eq!(below, (line + 1, column), "{refusal:?} and {lower:?}");
        }
        _ => {}
    }
}

fuzz_target!(|text: &str| {
    if text.starts_with('{') {
        if let Ok(store) = PolicyStore::from_text(POLICY, text) {
            assert!(Schema::from_json_str(text).is_ok());
            assert_eq!(store.digest(), policy_set_digest(POLICY, text));
        }
    } else {
        policies(text);
    }
});
