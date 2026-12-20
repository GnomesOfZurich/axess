//! Payload encryption: the [`EncryptedBlob`] body and the associated data
//! that binds it to its envelope.
//!
//! The envelope does not require encryption. A producer that wants the
//! payload hidden from the broker puts an [`EncryptedBlob`] in
//! [`EventBody::Encrypted`]; a subscriber without the key still reads the
//! id, kind, time, tenant, subject, actor and status. Single sensitive
//! fields in a clear payload are tokenised instead, with axess-core's
//! `PiiToken` and `DevicePiiStore`.

use std::time::SystemTime;

use axess_strings::ShortString;

use crate::id::{EventId, TenantId};
use crate::kind::{EventPayload, KindTag};
use crate::status::EventStatus;
use crate::subject::{EventSubject, EventSubjectRef};
use crate::trace::TraceContext;
use crate::{Event, EventBody};

/// Reference to a key in a KMS / key registry. The envelope crate
/// stores only the id; key material lives wherever your KMS does.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct KeyId(ShortString);

impl KeyId {
    /// Construct from any string slice.
    #[inline]
    pub fn new(s: &str) -> Self {
        Self(ShortString::new(s))
    }

    /// Construct from a `&'static str` without allocating.
    #[inline]
    pub const fn from_static(s: &'static str) -> Self {
        Self(ShortString::from_static(s))
    }

    /// Borrow as `&str`.
    #[inline]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// AEAD algorithm identifier on an encrypted payload. Two values
/// today; extend via a new variant + `envelope_version` bump when a
/// third is added.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AeadAlgorithm {
    /// AES-256 in GCM mode (NIST SP 800-38D). Hardware-accelerated on
    /// most modern CPUs.
    Aes256Gcm,
    /// ChaCha20 with Poly1305 (RFC 8439). Constant-time without
    /// dedicated hardware; preferred on platforms lacking AES-NI.
    ChaCha20Poly1305,
}

/// Encrypted payload bytes. Replaces a clear payload in the
/// [`EventBody`] for events that should remain
/// opaque to brokers and unauthorised subscribers.
///
/// Decryption produces the plaintext bytes; the recipient knows what
/// type to deserialise as via the envelope's
/// [`kind`](crate::Event::kind) field.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedBlob {
    /// KMS reference for the key the payload was encrypted under.
    pub key_id: KeyId,
    /// AEAD algorithm in use.
    pub algorithm: AeadAlgorithm,
    /// AEAD nonce (96 bits; standard for both supported algorithms).
    pub nonce: [u8; 12],
    /// Authenticated ciphertext, including the AEAD tag.
    pub ciphertext: Vec<u8>,
}

/// Every envelope field a reader acts on, for [`envelope_aad_v2`].
///
/// A producer that is about to seal a payload has these in hand (the key and
/// algorithm it chose, the event it is building); a reader that holds a
/// stored [`Event`] with an [`EventBody::Encrypted`] body gets the same value
/// from [`envelope_aad_for`].
#[derive(Clone, Copy, Debug)]
pub struct EnvelopeFields<'a> {
    /// The event id.
    pub id: &'a EventId,
    /// The envelope schema version, as in [`Event::envelope_version`].
    pub envelope_version: u8,
    /// Microseconds since the Unix epoch, as in [`Event::time_micros`].
    pub time_micros: i64,
    /// The tenant scope.
    pub tenant: Option<&'a TenantId>,
    /// The kind tag.
    pub kind: &'a KindTag,
    /// Who the event is about.
    pub subject: Option<&'a EventSubject>,
    /// Who initiated the event.
    pub actor: Option<&'a EventSubject>,
    /// The W3C trace context.
    pub trace_context: Option<&'a TraceContext>,
    /// The outcome bucket.
    pub status: EventStatus,
    /// The key the payload is sealed under.
    pub key_id: &'a KeyId,
    /// The AEAD algorithm the payload is sealed with.
    pub algorithm: AeadAlgorithm,
}

/// Associated data to seal an [`EncryptedBlob`] under, binding the
/// ciphertext to the envelope it travels in: the second AAD tag.
///
/// Pass this value as the AAD when sealing (the `aad` of `aes-gcm`'s and
/// `chacha20poly1305`'s `Payload`) and again when opening. A blob whose
/// event was then changed in any of these fields fails to open: the id,
/// kind, tenant, subject, status, actor, time, envelope version, trace
/// context, and the blob's algorithm and key id. Without it, anyone who can
/// write the store could move a valid ciphertext into another event or
/// tenant. This crate does no sealing itself.
///
/// The encoding is injective: every field is length-prefixed, an absent
/// optional field differs from any present one, and the label
/// `axess-events/envelope-aad/v2` leads.
///
/// Events sealed before 0.18.0 carry the first tag, which bound only the
/// id, kind, tenant and subject. A reader refuses it unless it opts in;
/// see [`FirstTag`] and [`open_aads_for`].
///
/// # Panics
///
/// If a field is longer than `u32::MAX` bytes: a length that saturated
/// would let two different oversized fields share one encoding.
#[must_use]
pub fn envelope_aad_v2(fields: &EnvelopeFields<'_>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    put(&mut buf, b"axess-events/envelope-aad/v2");
    put(&mut buf, fields.id.as_bytes());
    buf.push(fields.envelope_version);
    buf.extend_from_slice(&fields.time_micros.to_be_bytes());
    put(&mut buf, fields.kind.as_str().as_bytes());
    put_tenant(&mut buf, fields.tenant);
    put_subject(&mut buf, fields.subject);
    put_subject(&mut buf, fields.actor);
    match fields.trace_context {
        None => buf.push(0),
        Some(t) => {
            buf.push(1);
            buf.extend_from_slice(&t.trace_id);
            buf.extend_from_slice(&t.span_id);
            buf.push(t.flags);
        }
    }
    buf.push(match fields.status {
        EventStatus::Success => 1,
        EventStatus::Failure => 2,
        EventStatus::Info => 3,
    });
    put(&mut buf, fields.key_id.as_str().as_bytes());
    buf.push(match fields.algorithm {
        AeadAlgorithm::Aes256Gcm => 1,
        AeadAlgorithm::ChaCha20Poly1305 => 2,
    });
    buf
}

/// The second-tag associated data of a stored event, read from the event's
/// own fields and its blob. `None` when the body is
/// [`EventBody::Clear`]: there is no ciphertext to open.
///
/// Seal under this value, and open under it: it is the only associated
/// data a reader tries by default. A reader that still holds events sealed
/// under the first tag names that with [`FirstTag`] and opens with the
/// values [`open_aads_for`] lists.
#[must_use]
pub fn envelope_aad_for<P: EventPayload>(event: &Event<P>) -> Option<Vec<u8>> {
    let EventBody::Encrypted(blob) = &event.body else {
        return None;
    };
    Some(envelope_aad_v2(&EnvelopeFields {
        id: &event.id,
        envelope_version: event.envelope_version,
        time_micros: event.time_micros,
        tenant: event.tenant_id.as_ref(),
        kind: &event.kind,
        subject: event.subject.as_ref(),
        actor: event.actor.as_ref(),
        trace_context: event.trace_context.as_ref(),
        status: event.status,
        key_id: &blob.key_id,
        algorithm: blob.algorithm,
    }))
}

/// Whether a reader tries the first AAD tag, which authenticated only id,
/// kind, tenant and subject, when the second fails.
///
/// The default, [`Reject`](Self::Reject), opens only events sealed under
/// the second tag.
///
/// # Security
///
/// An event under the first tag can have its status, actor or time
/// rewritten at rest and still open, so [`Accept`](Self::Accept) and
/// [`AcceptUntil`](Self::AcceptUntil) accept such a rewrite. The
/// `AcceptUntil` cutoff is read on the reader's clock, since the first tag
/// does not authenticate the event's own time.
///
/// # Re-sealing events under the first tag
///
/// Releases before 0.18.0 sealed under the first tag. The process that
/// holds the key re-seals such events once, before its readers run under
/// the default:
///
/// 1. Read each stored event whose body is [`EventBody::Encrypted`] and open
///    it with the values `open_aads_for(&event, FirstTag::Accept, now)`
///    lists, in order.
/// 2. An event that opens under the first value is sealed under the second
///    tag already; leave it.
/// 3. An event that opens only under the second value was sealed under the
///    first tag: seal its plaintext again under [`envelope_aad_for`] with a
///    fresh nonce and write the event back.
/// 4. An event that opens under neither is damaged or was sealed under
///    another key; it is not a first-tag event and the pass does not fix it.
///
/// The re-seal binds the fields as stored at that moment; it cannot show
/// they were never rewritten, only stop later rewrites. Events past
/// retention need no pass. During a rolling upgrade from a release before
/// 0.18.0, readers use [`AcceptUntil`](Self::AcceptUntil) with the end of
/// the upgrade, and the pass runs after the last old writer is gone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FirstTag {
    /// Never try the first tag: only an event sealed under the second
    /// opens. The default.
    #[default]
    Reject,
    /// Try the first tag while the reader's clock is before this instant,
    /// and refuse it from then on: the opt-in for a rolling upgrade or a
    /// re-seal pass with a known end.
    AcceptUntil(SystemTime),
    /// Try the first tag after the second, with no end date: the opt-in for
    /// the pass that re-seals such events, and for a reader that must open
    /// them before that pass has run.
    Accept,
}

impl FirstTag {
    /// Whether a reader whose clock reads `now` tries the first tag.
    #[must_use]
    pub fn accepts_at(self, now: SystemTime) -> bool {
        match self {
            Self::Reject => false,
            Self::AcceptUntil(cutoff) => now < cutoff,
            Self::Accept => true,
        }
    }
}

/// The associated data to try, in order, when opening an encrypted event
/// under a [`FirstTag`] policy read at `now`, the reader's clock: the second
/// tag, then the first while the policy accepts it. `None` when the body is
/// [`EventBody::Clear`].
///
/// Under [`FirstTag::Reject`] this lists only the value
/// [`envelope_aad_for`] returns, so a reader under the default can call that
/// instead. Opening under the first entry authenticates every field;
/// opening under the second authenticates only id, kind, tenant and
/// subject. An event that opens under none was rewritten, damaged, or
/// sealed under a first tag the policy refuses.
#[must_use]
pub fn open_aads_for<P: EventPayload>(
    event: &Event<P>,
    first_tag: FirstTag,
    now: SystemTime,
) -> Option<Vec<Vec<u8>>> {
    let mut aads = vec![envelope_aad_for(event)?];
    if first_tag.accepts_at(now) {
        aads.push(first_tag_aad(event));
    }
    Some(aads)
}

/// The first-tag AAD of a stored event, read from its own fields: the id,
/// kind, tenant and subject, and nothing else. Kept to open events sealed
/// before the second tag existed, for a reader that names [`FirstTag`];
/// nothing seals under it.
fn first_tag_aad<P: EventPayload>(event: &Event<P>) -> Vec<u8> {
    first_tag_aad_of(
        &event.id,
        &event.kind,
        event.tenant_id.as_ref(),
        event.subject.as_ref(),
    )
}

/// The first-tag encoding of the four fields it binds.
fn first_tag_aad_of(
    id: &EventId,
    kind: &KindTag,
    tenant: Option<&TenantId>,
    subject: Option<&EventSubject>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    put(&mut buf, b"axess-events/envelope-aad/v1");
    put(&mut buf, id.as_bytes());
    put(&mut buf, kind.as_str().as_bytes());
    put_tenant(&mut buf, tenant);
    put_subject(&mut buf, subject);
    buf
}

fn put(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = field_len(bytes.len()).expect("an AAD field is longer than u32::MAX bytes");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn put_tenant(buf: &mut Vec<u8>, tenant: Option<&TenantId>) {
    match tenant {
        Some(t) => {
            buf.push(1);
            put(buf, t.as_bytes());
        }
        None => buf.push(0),
    }
}

fn put_subject(buf: &mut Vec<u8>, subject: Option<&EventSubject>) {
    match subject.map(EventSubject::as_ref) {
        None => buf.push(0),
        Some(EventSubjectRef::User(u)) => {
            buf.push(1);
            put(buf, u.as_bytes());
        }
        Some(EventSubjectRef::Tenant(t)) => {
            buf.push(2);
            put(buf, t.as_bytes());
        }
        Some(EventSubjectRef::Device(d)) => {
            buf.push(3);
            put(buf, d.as_bytes());
        }
        // The 16 bytes an event of an earlier release recorded, under the tag
        // it was sealed with: such an event opens only when exactly these
        // bytes are rebuilt, which no mapping of the id to its key could do.
        Some(EventSubjectRef::Session(recorded)) => {
            buf.push(4);
            put(buf, recorded.as_bytes());
        }
        Some(EventSubjectRef::Other { kind, id }) => {
            buf.push(5);
            put(buf, kind.as_bytes());
            put(buf, id.as_bytes());
        }
        Some(EventSubjectRef::SessionKey(key)) => {
            buf.push(6);
            put(buf, key.as_bytes());
        }
    }
}

/// The length prefix of an AAD field, or `None` when it does not fit.
fn field_len(len: usize) -> Option<u32> {
    u32::try_from(len).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::UserId;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_field_over_four_gib_has_no_length_prefix() {
        assert_eq!(field_len(u32::MAX as usize), Some(u32::MAX));
        assert_eq!(field_len(u32::MAX as usize + 1), None);
    }

    #[test]
    fn the_first_tag_aad_differs_when_any_field_it_binds_differs() {
        let id = EventId::NIL;
        let kind = KindTag::from_static("a.b.v1");
        let tenant = TenantId::from_bytes([1; 16]);
        let user = EventSubject::User(UserId::from_bytes([2; 16]));
        let base = first_tag_aad_of(&id, &kind, Some(&tenant), Some(&user));

        let other_id = EventId::from_bytes([9; 16]);
        let other_kind = KindTag::from_static("a.b.v2");
        let other_tenant = TenantId::from_bytes([3; 16]);
        let other_user = EventSubject::User(UserId::from_bytes([4; 16]));
        let tenant_subject = EventSubject::Tenant(TenantId::from_bytes([2; 16]));

        for changed in [
            first_tag_aad_of(&other_id, &kind, Some(&tenant), Some(&user)),
            first_tag_aad_of(&id, &other_kind, Some(&tenant), Some(&user)),
            first_tag_aad_of(&id, &kind, Some(&other_tenant), Some(&user)),
            first_tag_aad_of(&id, &kind, None, Some(&user)),
            first_tag_aad_of(&id, &kind, Some(&tenant), Some(&other_user)),
            first_tag_aad_of(&id, &kind, Some(&tenant), None),
            // Same 16 bytes, different subject class.
            first_tag_aad_of(&id, &kind, Some(&tenant), Some(&tenant_subject)),
        ] {
            assert_ne!(changed, base);
        }
        assert_eq!(
            first_tag_aad_of(&id, &kind, Some(&tenant), Some(&user)),
            base,
            "deterministic"
        );
    }
}
