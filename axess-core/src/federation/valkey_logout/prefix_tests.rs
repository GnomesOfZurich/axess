//! A prefix that would split the store over several cluster slots is refused
//! when the store is built, not on its first call.

use super::*;

/// A client that is never connected: nothing here sends a command.
fn idle_client() -> Client {
    Client::new(Config::default(), None, None, None)
}

/// An empty prefix, or one that begins with a closing brace, would leave the
/// hash tag empty: refused when the store is built, and the refusal names
/// the prefix. Every other prefix is taken.
#[test]
fn a_prefix_that_would_split_the_store_is_refused_when_the_store_is_built() {
    for prefix in ["", "}", "}x"] {
        let refused = ValkeySidStore::new(idle_client()).with_prefix(prefix).err();
        assert_eq!(
            refused,
            Some(SidPrefixError {
                prefix: prefix.to_string()
            }),
            "{prefix:?}"
        );
    }
    for prefix in ["x", "a}b", "a{b", "{axess}:logout"] {
        assert!(
            ValkeySidStore::new(idle_client())
                .with_prefix(prefix)
                .is_ok(),
            "{prefix:?}"
        );
    }
}
