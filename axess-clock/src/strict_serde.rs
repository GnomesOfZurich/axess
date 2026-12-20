//! A serde `with` module that reads a [`Timestamp`] to the grammar of
//! RFC 3339 alone, under the `serde` feature.
//!
//! The `Deserialize` of a [`Timestamp`] uses the compatible reader,
//! [`Timestamp::parse_rfc3339`]. A field whose text another party wrote
//! names this module instead, `#[serde(with = "axess_clock::strict_serde")]`, or
//! [`option`] for an `Option<Timestamp>` (with `#[serde(default)]` where
//! the field may be absent), and is read through
//! [`Timestamp::parse_rfc3339_strict`]:
//!
//! ```
//! use axess_clock::Timestamp;
//! use serde::de::IntoDeserializer;
//! use serde::de::value::{Error, StrDeserializer};
//!
//! let sent: StrDeserializer<'_, Error> = "2026-01-01T00:00:00Z".into_deserializer();
//! assert_eq!(
//!     axess_clock::strict_serde::deserialize(sent),
//!     Ok(Timestamp::from_utc(2026, 1, 1, 0, 0, 0).expect("a day of the calendar"))
//! );
//! let loose: StrDeserializer<'_, Error> = "2026-01-01 00:00:00 UTC".into_deserializer();
//! assert!(axess_clock::strict_serde::deserialize(loose).is_err());
//! ```
//!
//! A reading is written as the `Serialize` of a `Timestamp` writes it, the
//! text of [`Timestamp::to_rfc3339`], which this reader takes for every
//! reading in the years 0 to 9999. A number is refused, as a text outside
//! the grammar is.

use crate::timestamp::Timestamp;
use ::serde::de::{Deserialize, Deserializer, Error, Visitor};
use ::serde::ser::{Serialize, Serializer};
use std::fmt;

/// Writes `at` as the text of [`Timestamp::to_rfc3339`].
pub fn serialize<S: Serializer>(at: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
    at.serialize(serializer)
}

/// Reads a string through [`Timestamp::parse_rfc3339_strict`].
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Timestamp, D::Error> {
    Strict::deserialize(deserializer).map(|Strict(at)| at)
}

/// An optional [`Timestamp`] read the same way, for
/// `#[serde(default, with = "axess_clock::strict_serde::option")]`: an
/// absent or null value is `None`.
pub mod option {
    use super::{Strict, Timestamp};
    use ::serde::de::{Deserialize, Deserializer};
    use ::serde::ser::{Serialize, Serializer};

    /// Writes the reading as the text of [`Timestamp::to_rfc3339`], and
    /// `None` as the format's null.
    pub fn serialize<S: Serializer>(
        at: &Option<Timestamp>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        at.serialize(serializer)
    }

    /// Reads null as `None` and a string through
    /// [`Timestamp::parse_rfc3339_strict`].
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Timestamp>, D::Error> {
        Option::<Strict>::deserialize(deserializer).map(|read| read.map(|Strict(at)| at))
    }
}

/// A reading read through the strict reader.
struct Strict(Timestamp);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Strict, D::Error> {
        deserializer.deserialize_str(StrictVisitor)
    }
}

/// Reads a string through [`Timestamp::parse_rfc3339_strict`].
struct StrictVisitor;

impl Visitor<'_> for StrictVisitor {
    type Value = Strict;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an RFC 3339 formatted date and time string")
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<Strict, E> {
        Timestamp::parse_rfc3339_strict(text)
            .map(Strict)
            .map_err(E::custom)
    }
}

#[cfg(test)]
mod tests;
