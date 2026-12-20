//! Event kinds: [`KindTag`], the kind as it travels, and [`EventPayload`],
//! the trait a payload enum implements.
//!
//! There is no central kind enum. Each application defines its own (axess
//! has `AuthEventKind`) and writes it as a [`KindTag`]. A broker routes on
//! the tag; a subscriber that owns the enum matches on it after decoding.

use axess_strings::ShortString;
use core::fmt;

use crate::subject::EventSubjectRef;

/// An event kind as it travels, such as `"auth.login_attempt.v2"`.
///
/// A [`ShortString`]: inline up to 22 bytes, shared above, and with no
/// allocation from a `&'static str`.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KindTag(ShortString);

impl KindTag {
    /// Construct from a string slice; allocates above 22 bytes. For a
    /// literal, use [`KindTag::from_static`].
    #[inline]
    pub fn new(s: &str) -> Self {
        Self(ShortString::new(s))
    }

    /// Construct from a `&'static str` without allocating, in `const`
    /// context if needed.
    #[inline]
    pub const fn from_static(s: &'static str) -> Self {
        Self(ShortString::from_static(s))
    }

    /// Borrow the wire form as `&str`.
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Display for KindTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for KindTag {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl From<ShortString> for KindTag {
    fn from(s: ShortString) -> Self {
        Self(s)
    }
}

/// An application's event payload enum.
///
/// [`EventPayload::kind_tag`] names the payload's kind. The envelope stores
/// the [`KindTag`], so a subscriber can route an event without decoding its
/// payload.
///
/// # Implementing
///
/// A kind enum whose `Display` writes the dotted form
/// (`"auth.login_attempt.v2"`), and the payload enum:
///
/// ```ignore
/// pub enum AuthEventKind {
///     LoginAttemptV1,
///     DeviceFirstSeenV1,
/// }
/// impl core::fmt::Display for AuthEventKind { /* dotted form */ }
///
/// pub enum AuthEventPayload {
///     LoginAttempt(LoginAttempt),
///     DeviceFirstSeen(DeviceFirstSeen),
/// }
/// impl AuthEventPayload {
///     fn kind(&self) -> AuthEventKind { /* match self … */ }
/// }
/// impl axess_events::EventPayload for AuthEventPayload {
///     fn kind_tag(&self) -> axess_events::KindTag {
///         axess_events::KindTag::new(&self.kind().to_string())
///     }
///     #[cfg(feature = "serde")]
///     fn to_inner_json(&self) -> serde_json::Value {
///         match self {
///             Self::LoginAttempt(v) => serde_json::to_value(v).unwrap_or_default(),
///             Self::DeviceFirstSeen(v) => serde_json::to_value(v).unwrap_or_default(),
///         }
///     }
/// }
/// ```
pub trait EventPayload: Clone + fmt::Debug + Send + Sync + 'static {
    /// Wire-form discriminator for this payload value.
    fn kind_tag(&self) -> KindTag;

    /// JSON of the value the variant wraps, without the enum tag: `{...}`
    /// where `serde_json::to_value` of the enum gives `{"LoginAttempt":
    /// {...}}`. For subscribers that want a flat shape, such as a SIEM
    /// forwarder or audit columns. One `match` arm per variant.
    #[cfg(feature = "serde")]
    fn to_inner_json(&self) -> serde_json::Value;

    /// The entity the payload is about, borrowed. `None` by default;
    /// override it where a payload carries an id a subscriber filters by:
    ///
    /// ```ignore
    /// use axess_events::{EventPayload, EventSubjectRef, KindTag};
    ///
    /// impl EventPayload for MyPayload {
    ///     fn kind_tag(&self) -> KindTag { /* … */ }
    ///     #[cfg(feature = "serde")]
    ///     fn to_inner_json(&self) -> serde_json::Value { /* … */ }
    ///
    ///     fn subject_ref(&self) -> Option<EventSubjectRef<'_>> {
    ///         Some(match self {
    ///             Self::InvoicePaid(v) =>
    ///                 EventSubjectRef::Other { kind: "billing.invoice", id: &v.invoice_id },
    ///             Self::ApprovalRequested(v) =>
    ///                 EventSubjectRef::Other { kind: &v.target_type, id: &v.target_id },
    ///         })
    ///     }
    /// }
    /// ```
    #[inline]
    fn subject_ref(&self) -> Option<EventSubjectRef<'_>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_writes_as_str() {
        let tag = KindTag::new("auth.login_attempt.v2");
        assert_eq!(format!("{tag}"), "auth.login_attempt.v2");
    }

    #[test]
    fn from_str_carries_payload() {
        let tag: KindTag = "auth.login_attempt.v2".into();
        assert_eq!(tag.as_str(), "auth.login_attempt.v2");
    }

    #[test]
    fn from_short_string_carries_payload() {
        let s = ShortString::new("auth.session.cycled.v1");
        let tag: KindTag = s.into();
        assert_eq!(tag.as_str(), "auth.session.cycled.v1");
    }
}
