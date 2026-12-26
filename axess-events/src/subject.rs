//! [`EventSubject`]: the entity an event is *about* or *initiated by*.
//!
//! Two envelope fields use this type: `subject` (whose state changed,
//! who failed an attempt) and `actor` (who initiated). They differ for
//! impersonation (`actor` = admin, `subject` = impersonated user) and
//! for autonomous flows (`actor` = system principal).

use crate::id::{DeviceId, SessionKey, TenantId, UserId};
use crate::kind::KindTag;
use axess_strings::ShortString;

// The definitions sit in a private module because rkyv's derive writes a
// second public type beside each, `EventSubjectResolver` and
// `RecordedSessionIdResolver`, whose fields it does not document. A
// resolver has no use by name (it is `<T as rkyv::Archive>::Resolver`), so
// it gets no path, and the documented names are exported from here.
mod owned {
    use crate::id::{DeviceId, SessionId, SessionKey, TenantId, UserId};
    use crate::kind::KindTag;
    use axess_strings::ShortString;

    /// The id of a session as an event written before 0.20.0 recorded it.
    ///
    /// Only the `serde` and `rkyv` decoders of
    /// [`EventSubject`](crate::EventSubject) produce one: there is no
    /// constructor, `From`, `FromStr` or `Default`. A new event names a
    /// session by its key
    /// ([`EventSubject::SessionKey`](crate::EventSubject::SessionKey)).
    ///
    /// It serialises unchanged (`{"Session":"<uuid>"}` in JSON, 16 bytes
    /// in rkyv), so a stored event can be copied to another store.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
    #[cfg_attr(feature = "serde", serde(transparent))]
    #[cfg_attr(
        feature = "rkyv",
        derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
    )]
    pub struct RecordedSessionId(SessionId);

    impl RecordedSessionId {
        /// The key of the recorded session, the name newer events give it.
        #[must_use]
        pub fn key(&self) -> SessionKey {
            SessionKey::of(&self.0)
        }

        /// The 16 bytes the event recorded, which the associated data of a
        /// sealed event authenticated.
        #[must_use]
        pub fn as_bytes(&self) -> &[u8; 16] {
            self.0.as_bytes()
        }

        /// A recorded id for this crate's own tests.
        #[cfg(test)]
        pub(crate) fn recorded(id: SessionId) -> Self {
            Self(id)
        }
    }

    /// The entity an event refers to.
    ///
    /// The typed variants cover the workspace's ids;
    /// [`EventSubject::Other`] holds an application's own kind and id. To
    /// inspect a subject without allocating (routing, filtering, tracing),
    /// borrow it as an [`EventSubjectRef`](crate::EventSubjectRef) with
    /// [`EventSubject::as_ref`].
    #[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
    #[cfg_attr(
        feature = "rkyv",
        derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
    )]
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum EventSubject {
        /// Subject is a user.
        User(UserId),
        /// Subject is a tenant (cross-tenant operations only).
        Tenant(TenantId),
        /// Subject is a device.
        Device(DeviceId),
        /// Subject is a session, named by the id an event written before
        /// 0.20.0 recorded. Read from a stored event; it cannot be built.
        Session(RecordedSessionId),
        /// Subject is a session, named by its key.
        SessionKey(SessionKey),
        /// An application's own subject: `kind` names the entity class
        /// (such as `"billing.invoice"`), `id` its id.
        Other {
            /// Entity-class discriminator.
            kind: KindTag,
            /// Domain-opaque identifier.
            id: ShortString,
        },
    }
}

#[cfg(feature = "rkyv")]
pub use owned::{ArchivedEventSubject, ArchivedRecordedSessionId};
pub use owned::{EventSubject, RecordedSessionId};

impl EventSubject {
    /// Borrowed view of this subject, without allocating.
    #[must_use]
    pub fn as_ref(&self) -> EventSubjectRef<'_> {
        match self {
            EventSubject::User(id) => EventSubjectRef::User(id),
            EventSubject::Tenant(id) => EventSubjectRef::Tenant(id),
            EventSubject::Device(id) => EventSubjectRef::Device(id),
            EventSubject::Session(id) => EventSubjectRef::Session(id),
            EventSubject::SessionKey(key) => EventSubjectRef::SessionKey(key),
            EventSubject::Other { kind, id } => EventSubjectRef::Other {
                kind: kind.as_str(),
                id: id.as_str(),
            },
        }
    }
}

impl<'a> From<&'a EventSubject> for EventSubjectRef<'a> {
    fn from(s: &'a EventSubject) -> Self {
        s.as_ref()
    }
}

/// Borrowed view of an [`EventSubject`], for routing, filtering and
/// tracing without allocating.
///
/// Its variants match [`EventSubject`]'s one for one. Get one from an owned
/// subject with [`EventSubject::as_ref`], or build it from a payload's own
/// field, as an
/// [`EventPayload::subject_ref`](crate::EventPayload::subject_ref)
/// implementation does: `EventSubjectRef::Other { kind: "billing.invoice",
/// id: &invoice.id }`.
///
/// It is not serialisable; to store one, call
/// [`EventSubjectRef::to_owned`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventSubjectRef<'a> {
    /// Subject is a user.
    User(&'a UserId),
    /// Subject is a tenant (cross-tenant operations only).
    Tenant(&'a TenantId),
    /// Subject is a device.
    Device(&'a DeviceId),
    /// Subject is a session, named by the id an event written before 0.20.0
    /// recorded; mirrors [`EventSubject::Session`].
    Session(&'a RecordedSessionId),
    /// Subject is a session, named by its key.
    SessionKey(&'a SessionKey),
    /// An application's own subject; matches [`EventSubject::Other`].
    Other {
        /// Entity-class discriminator.
        kind: &'a str,
        /// Domain-opaque identifier within that class.
        id: &'a str,
    },
}

impl EventSubjectRef<'_> {
    /// An owned copy. Allocates only for `Other` when its strings are
    /// longer than the inline capacity.
    #[must_use]
    pub fn to_owned(&self) -> EventSubject {
        match *self {
            EventSubjectRef::User(id) => EventSubject::User(*id),
            EventSubjectRef::Tenant(id) => EventSubject::Tenant(*id),
            EventSubjectRef::Device(id) => EventSubject::Device(*id),
            EventSubjectRef::Session(id) => EventSubject::Session(*id),
            EventSubjectRef::SessionKey(key) => EventSubject::SessionKey(*key),
            EventSubjectRef::Other { kind, id } => EventSubject::Other {
                kind: KindTag::new(kind),
                id: ShortString::new(id),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axess_identity::mint_v4_default;
    use std::collections::HashMap;

    fn some_user() -> UserId {
        UserId::from_uuid(mint_v4_default())
    }
    fn some_tenant() -> TenantId {
        TenantId::from_uuid(mint_v4_default())
    }
    fn some_device() -> DeviceId {
        DeviceId::from_uuid(mint_v4_default())
    }
    fn some_recorded_session() -> RecordedSessionId {
        RecordedSessionId::recorded(crate::id::SessionId::from_uuid(mint_v4_default()))
    }
    fn some_session_key() -> SessionKey {
        SessionKey::of(&crate::id::SessionId::from_uuid(mint_v4_default()))
    }

    /// A recorded session id hands out the bytes the event recorded: they
    /// are in the associated data an old sealed event is opened with.
    #[test]
    fn a_recorded_session_id_gives_the_bytes_it_recorded() {
        let id = crate::id::SessionId::from_uuid(mint_v4_default());
        assert_eq!(RecordedSessionId::recorded(id).as_bytes(), id.as_bytes());
    }

    #[test]
    fn as_ref_projects_typed_variants_by_reference() {
        let u = some_user();
        let subj = EventSubject::User(u);
        match subj.as_ref() {
            EventSubjectRef::User(id) => assert_eq!(id, &u),
            other => panic!("expected User, got {other:?}"),
        }
    }

    #[test]
    fn as_ref_projects_other_as_borrowed_str_pair() {
        let subj = EventSubject::Other {
            kind: KindTag::new("Instrument"),
            id: ShortString::new("inst-aapl-123"),
        };
        match subj.as_ref() {
            EventSubjectRef::Other { kind, id } => {
                assert_eq!(kind, "Instrument");
                assert_eq!(id, "inst-aapl-123");
            }
            other => panic!("expected Other, got {other:?}"),
        }
    }

    #[test]
    fn as_ref_roundtrips_every_variant() {
        let subjects = [
            EventSubject::User(some_user()),
            EventSubject::Tenant(some_tenant()),
            EventSubject::Device(some_device()),
            EventSubject::Session(some_recorded_session()),
            EventSubject::SessionKey(some_session_key()),
            EventSubject::Other {
                kind: KindTag::new("Case"),
                id: ShortString::new("case-42"),
            },
        ];
        for original in &subjects {
            let roundtripped = original.as_ref().to_owned();
            assert_eq!(&roundtripped, original, "roundtrip lost data");
        }
    }

    #[test]
    fn from_ref_impl_matches_as_ref() {
        let subj = EventSubject::Tenant(some_tenant());
        let via_as_ref: EventSubjectRef<'_> = subj.as_ref();
        let via_from: EventSubjectRef<'_> = (&subj).into();
        assert_eq!(via_as_ref, via_from);
    }

    #[test]
    fn event_subject_ref_is_hashable_for_per_subject_bucketing() {
        // Consumers key hash-maps by subject for per-subject counters,
        // rate limits, dedup: verify the Hash derive stands up.
        let u = some_user();
        let t = some_tenant();
        let subjects = [
            EventSubject::User(u),
            EventSubject::Tenant(t),
            EventSubject::Other {
                kind: KindTag::new("Instrument"),
                id: ShortString::new("inst-a"),
            },
        ];
        let mut counts: HashMap<EventSubjectRef<'_>, usize> = HashMap::new();
        for s in &subjects {
            *counts.entry(s.as_ref()).or_default() += 1;
        }
        assert_eq!(
            counts.len(),
            3,
            "three distinct subjects should not collide"
        );
        for &n in counts.values() {
            assert_eq!(n, 1);
        }
    }

    #[test]
    fn event_subject_ref_is_copy() {
        // Consumers pattern-match then log/route in the same scope;
        // `Copy` keeps the ergonomics off: no manual clones on the
        // borrowed view.
        let u = some_user();
        let subj = EventSubject::User(u);
        let borrowed = subj.as_ref();
        let also_borrowed = borrowed; // Copy
        assert_eq!(borrowed, also_borrowed);
    }
}
