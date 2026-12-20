//! Short, immutable string type for identifiers in the axess workspace.
//!
//! [`ShortString`] is for values that are built once and then hashed,
//! compared and cloned often: event kinds, event subject ids, key ids.
//!
//! A value is 24 bytes and takes one of three forms:
//!
//! - up to 22 bytes, held inline with no allocation;
//! - a `&'static str` from [`from_static`](ShortString::from_static),
//!   referenced in place with no allocation;
//! - anything longer, an `Arc<str>` shared on clone.
//!
//! # Choosing between `ShortString`, `CompactString` and `Arc<str>`
//!
//! `CompactString` is a mutable `String` that avoids allocating for short
//! text. Past its inline buffer, a clone allocates and copies. A
//! `ShortString` past its inline buffer is shared, so a clone is a
//! refcount increment, and a clone of a `from_static` value copies a
//! pointer with no atomic operation.
//!
//! The `short_string` benchmark on a 42-byte SPIFFE-derived id, which is
//! above every inline buffer (Apple M4 Max):
//!
//! | 42-byte id | `ShortString` | `CompactString` | `Arc<str>` |
//! |---|---|---|---|
//! | clone     | 3.75 ns | 20.9 ns | 3.85 ns |
//! | equality  | 3.18 ns | 5.80 ns | 1.70 ns |
//! | construct | 23.5 ns | 22.0 ns | 23.8 ns |
//!
//! `Arc<str>` is 16 bytes and compares faster, but it has no `&'static
//! str` form: every construction allocates, and none can appear in a
//! `const`.
//!
//! Use `CompactString` for text that is pushed to, truncated or built up.
//! Use [`ShortString`] for an identifier fixed at construction.
//!
//! The crate forbids `unsafe`, so [`as_str`](ShortString::as_str) on an
//! inline value checks UTF-8 on each call (about 3.6 ns against 0.6 ns
//! for `CompactString`). The static and shared forms pay nothing extra.
//! Equality, ordering and hashing compare bytes and do not pay it.
//!
//! Both `ShortString` and `CompactString` archive to
#![cfg_attr(feature = "rkyv", doc = "[`rkyv::string::ArchivedString`],")]
#![cfg_attr(not(feature = "rkyv"), doc = "`rkyv::string::ArchivedString`,")]
//! so switching between them does not change the archived form.
//!
//! # Quick start
//!
//! ```
//! use axess_strings::ShortString;
//!
//! let s = ShortString::new("auth.login_attempt.v2");
//! assert_eq!(s.as_str(), "auth.login_attempt.v2");
//! assert_eq!(s.len(), 21);
//!
//! const KIND_LOGIN_V2: ShortString =
//!     ShortString::from_static("auth.login_attempt.v2");
//! assert_eq!(KIND_LOGIN_V2, s);
//! ```
//!
//! # Feature flags
//!
//! | Feature | Default | Effect |
//! |---------|---------|--------|
#![cfg_attr(
    feature = "serde",
    doc = "| `serde` | yes | [`serde::Serialize`] / [`serde::Deserialize`] forwarding to/from a string. |"
)]
#![cfg_attr(
    not(feature = "serde"),
    doc = "| `serde` | yes | `serde::Serialize` / `serde::Deserialize` forwarding to/from a string. |"
)]
#![cfg_attr(
    feature = "rkyv",
    doc = "| `rkyv`  | no  | rkyv `Archive` / `Serialize` / `Deserialize` forwarding to [`rkyv::string::ArchivedString`]. |"
)]
#![cfg_attr(
    not(feature = "rkyv"),
    doc = "| `rkyv`  | no  | rkyv `Archive` / `Serialize` / `Deserialize` forwarding to `rkyv::string::ArchivedString`. |"
)]
//! | `full`  | no  | Both `serde` and `rkyv`. |
//!
//! There is no `sqlx` feature. To bind a value in a query, pass
//! [`as_str`](ShortString::as_str).

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod repr;

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::str::FromStr;

use crate::repr::Repr;

/// Immutable 24-byte string for identifiers.
///
/// Up to 22 bytes are held inline, a [`from_static`](Self::from_static)
/// value points at `'static` memory, and anything longer is a shared
/// `Arc<str>`. Which form a value takes does not change its behaviour.
#[derive(Clone)]
pub struct ShortString(Repr);

impl ShortString {
    /// Construct from a string slice: inline up to 22 bytes, one shared
    /// allocation above. For a literal, [`from_static`](Self::from_static)
    /// never allocates.
    #[inline]
    pub fn new(s: impl AsRef<str>) -> Self {
        Self(Repr::from_str(s.as_ref()))
    }

    /// Bytes that [`new`](Self::new) holds without allocating: 22.
    ///
    /// A 24-byte value without `unsafe` has room for no more: the other
    /// forms hold a 16-byte pointer, and the tag and length take a byte
    /// each. Subject ids built from SPIFFE URIs (about 42 bytes) allocate.
    pub const INLINE_CAPACITY: usize = crate::repr::INLINE_CAP;

    /// Whether the value holds its bytes in the struct itself.
    ///
    /// True when it was copied from a string of at most
    /// [`INLINE_CAPACITY`](Self::INLINE_CAPACITY) bytes, as by
    /// [`new`](Self::new). A [`from_static`](Self::from_static) value is
    /// never inline. To ask whether anything was allocated, use
    /// [`is_allocated`](Self::is_allocated).
    pub fn is_inline(&self) -> bool {
        self.0.is_inline()
    }

    /// Whether a heap allocation stands behind this value.
    ///
    /// True only when a string longer than
    /// [`INLINE_CAPACITY`](Self::INLINE_CAPACITY) was copied into a
    /// shared buffer; false for inline and
    /// [`from_static`](Self::from_static) values.
    ///
    /// ```
    /// use axess_strings::ShortString;
    ///
    /// // A 42-byte id built at run time allocates; a clone shares it.
    /// let id = ShortString::new("spiffe://example.org/reporting-worker/acme");
    /// assert!(id.is_allocated());
    ///
    /// // The same id from a literal does not.
    /// const ID: ShortString =
    ///     ShortString::from_static("spiffe://example.org/reporting-worker/acme");
    /// assert!(!ID.is_allocated());
    /// assert!(!ID.is_inline());
    /// ```
    pub fn is_allocated(&self) -> bool {
        self.0.is_allocated()
    }

    /// Construct from a `&'static str` without allocating, at any length.
    /// Usable in a `const`.
    #[inline]
    pub const fn from_static(s: &'static str) -> Self {
        Self(Repr::from_static(s))
    }

    /// Borrow the contents as a `&str`.
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Number of UTF-8 bytes (matches [`str::len`]).
    #[inline]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the string is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.len() == 0
    }
}

impl Default for ShortString {
    fn default() -> Self {
        Self(Repr::empty())
    }
}

impl fmt::Display for ShortString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for ShortString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl PartialEq for ShortString {
    fn eq(&self, other: &Self) -> bool {
        // Bytes, not `as_str`: equal UTF-8 is equal bytes, and this
        // skips the validation an inline `as_str` would pay twice.
        self.0.as_bytes() == other.0.as_bytes()
    }
}

impl Eq for ShortString {}

impl PartialOrd for ShortString {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ShortString {
    fn cmp(&self, other: &Self) -> Ordering {
        // `str` orders bytewise, so this is the same order for less work.
        self.0.as_bytes().cmp(other.0.as_bytes())
    }
}

impl Hash for ShortString {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Byte-for-byte what `impl Hash for str` does: the bytes, then a
        // `0xff` terminator that keeps prefixes from colliding. Written
        // out rather than delegated so the inline form skips validation.
        //
        // This must stay in lockstep with `str` or the `Borrow<str>`
        // contract breaks and `HashMap::get(&str)` silently misses on
        // keys that are present. `hash_delegates_to_str_hash` in
        // `tests.rs` compares against a real `str` hash and fails if
        // std ever changes the encoding.
        state.write(self.0.as_bytes());
        state.write_u8(0xff);
    }
}

impl Deref for ShortString {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<str> for ShortString {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

/// Lets a `HashMap<ShortString, V>` be looked up with a `&str`.
impl std::borrow::Borrow<str> for ShortString {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl AsRef<[u8]> for ShortString {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl PartialEq<str> for ShortString {
    fn eq(&self, other: &str) -> bool {
        self.0.as_bytes() == other.as_bytes()
    }
}

// The remaining cross-type comparisons all defer to the `str` impl
// above, so there is one definition of what equality means here and it
// is the validation-free one.

impl PartialEq<&str> for ShortString {
    fn eq(&self, other: &&str) -> bool {
        self == *other
    }
}

impl PartialEq<String> for ShortString {
    fn eq(&self, other: &String) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<ShortString> for str {
    fn eq(&self, other: &ShortString) -> bool {
        other == self
    }
}

impl PartialEq<ShortString> for &str {
    fn eq(&self, other: &ShortString) -> bool {
        other == *self
    }
}

impl PartialEq<ShortString> for String {
    fn eq(&self, other: &ShortString) -> bool {
        other == self.as_str()
    }
}

impl From<ShortString> for String {
    fn from(s: ShortString) -> Self {
        s.as_str().to_owned()
    }
}

impl From<&str> for ShortString {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl From<String> for ShortString {
    fn from(s: String) -> Self {
        Self(Repr::from_str(&s))
    }
}

impl From<Box<str>> for ShortString {
    fn from(s: Box<str>) -> Self {
        Self(Repr::from_str(&s))
    }
}

impl FromStr for ShortString {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::new(s))
    }
}

// ── serde ──────────────────────────────────────────────────────────────

#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
impl serde::Serialize for ShortString {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[cfg(feature = "serde")]
#[cfg_attr(docsrs, doc(cfg(feature = "serde")))]
impl<'de> serde::Deserialize<'de> for ShortString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ShortString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ShortString::new(v))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ShortString::from(v))
            }
            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                Ok(ShortString::new(v))
            }
        }
        deserializer.deserialize_str(V)
    }
}

// ── rkyv ───────────────────────────────────────────────────────────────

#[cfg(feature = "rkyv")]
#[cfg_attr(docsrs, doc(cfg(feature = "rkyv")))]
const _: () = {
    use rkyv::{
        Archive, Place, Serialize,
        rancor::{Fallible, Source},
        ser::{Allocator, Writer},
        string::{ArchivedString, StringResolver},
    };

    impl Archive for ShortString {
        type Archived = ArchivedString;
        type Resolver = StringResolver;

        fn resolve(&self, resolver: Self::Resolver, out: Place<Self::Archived>) {
            ArchivedString::resolve_from_str(self.as_str(), resolver, out);
        }
    }

    impl<S> Serialize<S> for ShortString
    where
        S: Allocator + Fallible + Writer + ?Sized,
        S::Error: Source,
    {
        fn serialize(&self, serializer: &mut S) -> Result<Self::Resolver, S::Error> {
            ArchivedString::serialize_from_str(self.as_str(), serializer)
        }
    }

    impl<D> rkyv::Deserialize<ShortString, D> for ArchivedString
    where
        D: Fallible + ?Sized,
    {
        fn deserialize(&self, _: &mut D) -> Result<ShortString, D::Error> {
            Ok(ShortString::new(self.as_str()))
        }
    }
};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn round_trip_preserves_string(s in any::<String>()) {
            let ss = ShortString::new(&s);
            prop_assert_eq!(ss.as_str(), s.as_str());
            prop_assert_eq!(ss.len(), s.len());
        }

        #[test]
        fn equality_consistent_with_str(a in any::<String>(), b in any::<String>()) {
            let aa = ShortString::new(&a);
            let bb = ShortString::new(&b);
            prop_assert_eq!(aa == bb, a == b);
        }

        #[test]
        fn ordering_consistent_with_str(a in any::<String>(), b in any::<String>()) {
            let aa = ShortString::new(&a);
            let bb = ShortString::new(&b);
            prop_assert_eq!(aa.cmp(&bb), a.cmp(&b));
        }

        #[test]
        fn hash_consistent_with_eq(a in any::<String>()) {
            use std::collections::hash_map::DefaultHasher;
            let aa = ShortString::new(&a);
            let bb = ShortString::new(&a);
            let mut h1 = DefaultHasher::new();
            let mut h2 = DefaultHasher::new();
            aa.hash(&mut h1);
            bb.hash(&mut h2);
            prop_assert_eq!(h1.finish(), h2.finish());
        }

        #[cfg(feature = "serde")]
        #[test]
        fn serde_json_round_trips_arbitrary(s in any::<String>()) {
            let ss = ShortString::new(&s);
            let j = serde_json::to_string(&ss).unwrap();
            let back: ShortString = serde_json::from_str(&j).unwrap();
            prop_assert_eq!(back, ss);
        }
    }
}
