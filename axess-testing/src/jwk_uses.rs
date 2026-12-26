//! What a published key may be used for, as one table for every path that
//! verifies a signature with a key somebody else published.
//!
//! The right answers are RFC 7517's (sections 4.2 and 4.3), not the code's.
//! A key says what it is for in `use`, in `key_ops`, or in both, and then
//! the two must be consistent; a key that says neither is unrestricted. The
//! values of both are case-sensitive.
//!
//! Left out, because the RFC does not settle them: an empty `key_ops`, and
//! `verify` beside an unrelated operation, which a key set SHOULD NOT list.

use serde_json::{Value, json};

/// The two members of a key, and whether it may verify a signature.
#[derive(Debug, Clone, PartialEq)]
pub struct JwkUse {
    /// `use` and `key_ops`, those the key has.
    pub members: Value,
    /// Whether a signature may be verified with it.
    pub verifies: bool,
}

impl JwkUse {
    /// `jwk` with these members in place of its own `use` and `key_ops`.
    ///
    /// # Panics
    ///
    /// When `jwk` is not a JSON object.
    #[must_use]
    pub fn on(&self, mut jwk: Value) -> Value {
        let key = jwk.as_object_mut().expect("a JWK is an object");
        key.remove("use");
        key.remove("key_ops");
        let members = self.members.as_object().expect("the table's rows are");
        key.extend(members.clone());
        jwk
    }
}

/// Every case of the table.
#[must_use]
pub fn jwk_uses() -> Vec<JwkUse> {
    let verify = json!(["verify"]);
    let both = json!(["sign", "verify"]);
    [
        (json!({}), true),
        (json!({ "use": "sig" }), true),
        (json!({ "use": "enc" }), false),
        (json!({ "use": "SIG" }), false),
        (json!({ "key_ops": verify }), true),
        (json!({ "key_ops": both }), true),
        (json!({ "key_ops": ["Verify"] }), false),
        (json!({ "key_ops": ["sign"] }), false),
        (json!({ "key_ops": ["encrypt"] }), false),
        (json!({ "key_ops": ["encrypt", "wrapKey"] }), false),
        (json!({ "key_ops": ["deriveKey", "deriveBits"] }), false),
        (json!({ "key_ops": ["urn:example:seal"] }), false),
        (json!({ "use": "sig", "key_ops": verify }), true),
        // The two contradict each other.
        (json!({ "use": "sig", "key_ops": ["encrypt"] }), false),
        (json!({ "use": "enc", "key_ops": verify }), false),
    ]
    .map(|(members, verifies)| JwkUse { members, verifies })
    .into()
}
