//! The cache key: its parts cannot run into each other, the glob
//! characters a part may carry are escaped, and the TTL is never zero.

use super::*;
use crate::authz::cache::test_support::{CountingProvider, uid};

/// A sub-second TTL must still be a positive expiry.
#[test]
fn a_sub_second_ttl_is_a_positive_expiry() {
    for ttl in [Duration::from_millis(500), Duration::ZERO] {
        let ms = ttl_millis(ttl);
        assert!(ms >= 1, "{ttl:?} gave {ms}");
    }
    assert_eq!(ttl_millis(Duration::from_secs(60)), 60_000);
}

/// The glob characters a principal or tenant may carry are escaped, so a
/// principal `a[1]` matches its own key and a tenant `*` matches only
/// the tenant spelled `*`.
#[test]
fn glob_escape_neutralises_pattern_characters() {
    assert_eq!(
        glob_escape(r#"App::User::"a[1]""#),
        r#"App::User::"a\[1\]""#
    );
    assert_eq!(glob_escape("*"), r"\*");
    assert_eq!(glob_escape("plain-tenant"), "plain-tenant");
    assert_eq!(glob_escape(r"a\b?"), r"a\\b\?");
}

fn cache() -> ValkeyEntityCache<CountingProvider> {
    ValkeyEntityCache::new(CountingProvider::default(), Client::default())
}

#[test]
fn cache_key_distinguishes_inputs_and_carries_components() {
    let c = cache();
    let p = uid("App::User::\"alice\"");
    let r1 = uid("App::Doc::\"doc-1\"");
    let r2 = uid("App::Doc::\"doc-2\"");
    let a = uid("App::Action::\"View\"");

    let k1 = c.cache_key(&p, Some("t1"), &r1, &a, None);
    let k2 = c.cache_key(&p, Some("t1"), &r2, &a, None);
    let k3 = c.cache_key(&p, Some("t2"), &r1, &a, None);
    let k_none = c.cache_key(&p, None, &r1, &a, None);

    assert!(
        k1.contains("alice") && k1.contains("doc-1") && k1.contains("View"),
        "key must carry principal/resource/action: {k1}"
    );
    assert!(
        k1.starts_with(&format!("{{{DEFAULT_PREFIX}}}:authz-entities:")),
        "key must carry prefix namespace: {k1}"
    );
    assert_ne!(k1, k2, "different resources must yield different keys");
    assert_ne!(k1, k3, "different tenants must yield different keys");
    assert_ne!(
        k1, k_none,
        "Some(tenant) and None must yield different keys"
    );
    assert!(
        !k1.is_empty() && k1 != "xyzzy",
        "kills `String::new()` and `xyzzy` mutations"
    );
}

/// The parts of a key cannot run into each other: no tenant and an
/// empty tenant are different keys, a tenant that carries the separator
/// does not produce the segments of another tenant, and the pattern an
/// invalidation runs matches the key the same inputs produced.
#[test]
fn cache_key_parts_cannot_collide() {
    let c = cache();
    let p = uid("App::User::\"alice\"");
    let r = uid("App::Doc::\"doc-1\"");
    let a = uid("App::Action::\"View\"");

    assert_ne!(
        c.cache_key(&p, None, &r, &a, None),
        c.cache_key(&p, Some(""), &r, &a, None),
        "no tenant and an empty tenant share a key"
    );
    let piped = c.cache_key(&p, Some("x|y"), &r, &a, None);
    assert!(
        !piped.contains("|x|") && !piped.contains("|t:x|"),
        "a tenant carrying the separator produced the tenant `x`: {piped}"
    );
    assert_ne!(
        tenant_part(Some("a|b")),
        tenant_part(Some("a%7Cb")),
        "an escaped separator and a literal one stay apart"
    );
    assert_eq!(key_part("a%|b"), "a%25%7Cb");
    assert_eq!(tenant_part(None), "");
    assert_eq!(tenant_part(Some("")), "t:");
}

/// A session-state discriminator separates entries of one user and
/// tenant, and reaches the key only as a hash.
#[test]
fn cache_key_separates_sessions_by_discriminator_without_leaking_it() {
    let c = cache();
    let p = uid("App::User::\"alice\"");
    let r = uid("App::Doc::\"doc-1\"");
    let a = uid("App::Action::\"View\"");

    let plain = c.cache_key(&p, Some("t1"), &r, &a, None);
    let mfa = c.cache_key(&p, Some("t1"), &r, &a, Some("mfa=1"));
    let no_mfa = c.cache_key(&p, Some("t1"), &r, &a, Some("mfa=0"));
    assert_ne!(mfa, no_mfa);
    assert_ne!(plain, mfa);
    assert!(!mfa.contains("mfa=1"), "the discriminator is hashed: {mfa}");
    assert_eq!(mfa, c.cache_key(&p, Some("t1"), &r, &a, Some("mfa=1")));
    assert_eq!(hash_discriminator("mfa=1").len(), 64);
}

/// A resource or action of entity type `t` writes a segment that begins
/// `t:`, as the tenant segment does: invalidating the tenant its text would
/// spell leaves its entry alone, and invalidating the entry's own tenant
/// still drops it.
#[test]
fn a_resource_or_action_named_like_a_tenant_segment_is_not_that_tenant() {
    let c = cache();
    let p = uid(r#"App::User::"alice""#);
    let r = uid(r#"t::"acme""#);
    let a = uid(r#"t::"View""#);
    let key = c.cache_key(&p, Some("home"), &r, &a, None);

    for spelled in [r#":"acme""#, r#":"View""#, r#":"alice""#] {
        assert!(
            !glob_matches(&c.tenant_pattern(spelled), &key),
            "invalidating the tenant {spelled:?} reaches {key}"
        );
    }
    assert!(glob_matches(&c.tenant_pattern("home"), &key));
    assert!(glob_matches(
        &c.tenant_pattern("a:b"),
        &c.cache_key(&p, Some("a:b"), &r, &a, None)
    ));
    assert_ne!(tenant_part(Some("a:b")), tenant_part(Some("a%3Ab")));
}

/// SCAN MATCH as the server reads it: `*` any run, `?` any one character,
/// `[..]` one character of a class (`^` negates it, `a-z` is a range, `\`
/// takes the next character literally), and `\` the next character
/// literally.
fn glob_matches(pattern: &str, text: &str) -> bool {
    /// The class at the start of `p` (after its `[`): whether `c` is in it,
    /// and the pattern after its `]`; `None` for a class with no `]`.
    fn class(p: &[char], c: char) -> Option<(bool, &[char])> {
        let (negated, mut p) = match p.split_first() {
            Some(('^', rest)) => (true, rest),
            _ => (false, p),
        };
        let mut hit = false;
        loop {
            match p {
                [] => return None,
                [']', rest @ ..] => return Some((hit != negated, rest)),
                ['\\', x, rest @ ..] => {
                    hit |= *x == c;
                    p = rest;
                }
                [lo, '-', hi, rest @ ..] if *hi != ']' => {
                    let (lo, hi) = if lo <= hi { (*lo, *hi) } else { (*hi, *lo) };
                    hit |= (lo..=hi).contains(&c);
                    p = rest;
                }
                [x, rest @ ..] => {
                    hit |= *x == c;
                    p = rest;
                }
            }
        }
    }
    fn go(p: &[char], t: &[char]) -> bool {
        match p.split_first() {
            None => t.is_empty(),
            Some(('*', rest)) => (0..=t.len()).any(|i| go(rest, &t[i..])),
            Some(('?', rest)) => !t.is_empty() && go(rest, &t[1..]),
            Some(('[', rest)) => match t.split_first() {
                Some((c, t)) => class(rest, *c).is_some_and(|(hit, rest)| hit && go(rest, t)),
                None => false,
            },
            Some(('\\', rest)) => match rest.split_first() {
                Some((c, rest)) => t.first() == Some(c) && go(rest, &t[1..]),
                None => false,
            },
            Some((c, rest)) => t.first() == Some(c) && go(rest, &t[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    go(&p, &t)
}

/// The matcher reads a class as the server does, so a test of a prefix
/// that holds one shows what the server would match.
#[test]
fn the_matcher_reads_a_class_as_the_server_does() {
    assert!(glob_matches("a[1]", "a1"));
    assert!(!glob_matches("a[1]", "a[1]"));
    assert!(glob_matches("a[^1]", "a2"));
    assert!(glob_matches("a[0-9]b", "a7b"));
    assert!(glob_matches(r"a\[1\]", "a[1]"));
}

/// The cache's prefix may hold a glob character: the patterns its
/// invalidations scan with still match each of its own keys and no key of
/// a cache under another prefix that the character would read as a glob
/// over.
#[test]
fn a_prefix_holding_a_glob_character_is_matched_literally() {
    let p = uid(r#"App::User::"alice""#);
    let r = uid(r#"App::Doc::"doc-1""#);
    let a = uid(r#"App::Action::"View""#);
    for (prefix, other) in [
        ("app[1]", "app1"),
        ("app*", "app-other"),
        ("app?", "appX"),
        (r"app\x", "appx"),
        ("a[^b]", "ac"),
    ] {
        let ours = cache().with_prefix(prefix);
        let theirs = cache().with_prefix(other);
        let own = ours.cache_key(&p, Some("acme"), &r, &a, Some("s"));
        let foreign = theirs.cache_key(&p, Some("acme"), &r, &a, Some("s"));
        for pattern in [
            ours.key_prefix_pattern(),
            ours.tenant_pattern("acme"),
            ours.principal_pattern(&p),
            ours.resource_pattern(&r),
            ours.entry_pattern(&p, Some("acme"), &r, &a),
        ] {
            assert!(
                glob_matches(&pattern, &own),
                "{pattern} misses its own key {own}"
            );
            assert!(
                !glob_matches(&pattern, &foreign),
                "{pattern} reaches {foreign} of the prefix {other:?}"
            );
        }
    }
}

/// The slot an invalidation walks is the slot of the cache's keys, also for
/// a prefix whose pattern, escaped, would hash to another.
#[test]
fn an_invalidation_walks_the_slot_of_the_keys() {
    let p = uid(r#"App::User::"alice""#);
    let r = uid(r#"App::Doc::"doc-1""#);
    let a = uid(r#"App::Action::"View""#);
    for prefix in ["axess", "app[1]", "app*", "app?", r"app\x", "{t}:a", "a}b"] {
        let cache = cache().with_prefix(prefix);
        for key in [cache.cache_key(&p, None, &r, &a, None), cache.index_key(&r)] {
            assert_eq!(
                cache.slot(),
                ClusterHash::Custom(redis_keyslot(key.as_bytes())),
                "{key}"
            );
        }
    }
}

/// A hash tag is the prefix's first `{` and the first `}` after it, with
/// something between them, as the cluster reads a key.
#[test]
fn a_hash_tag_is_read_from_the_prefix_as_the_cluster_reads_it() {
    for tagged in ["{axess}", "{axess}:authz", "app:{t1}", "{a}{b}"] {
        assert!(has_hash_tag(tagged), "{tagged}");
    }
    for untagged in ["axess", "{}axess", "axess{", "axess}", "}{axess"] {
        assert!(!has_hash_tag(untagged), "{untagged}");
    }
}

/// An entry is named in the index of every entity it was built from and in
/// the resource's own, once: also when the provider left the resource out of
/// the set, since the entry is then still about that resource.
#[test]
fn an_entry_is_named_once_in_the_index_of_its_resource_and_of_each_entity() {
    let c = cache();
    let (doc, folder) = (uid("App::Doc::\"doc-1\""), uid("App::Folder::\"f\""));
    let of = |uids: &[&EntityUid]| {
        let entities = uids
            .iter()
            .map(|u| cedar_policy::Entity::with_uid((*u).clone()));
        let entities = Entities::from_entities(entities, None).unwrap();
        let mut keys = c.index_keys(&doc, &entities);
        keys.sort();
        keys
    };
    let mut both = vec![c.index_key(&doc), c.index_key(&folder)];
    both.sort();
    assert_eq!(of(&[&doc, &folder]), both);
    assert_eq!(of(&[&folder]), both, "the resource is not in the set");
    assert_eq!(of(&[]), [c.index_key(&doc)]);
}
