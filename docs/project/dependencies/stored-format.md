# Stored session formats

## What is written and what is read

Every session store (SQLite, PostgreSQL, MySQL, Valkey) writes a session as
MessagePack, sealed with AES-256-GCM when the store holds a
`SessionCrypto`: `SessionCodec::encode_bytes` serialises with
`rmp_serde::to_vec_named` on every write. A read accepts MessagePack and
nothing else: `SessionCodec::decode_payload` decodes with
`rmp_serde::from_slice`, in the shape the library writes, and then reads the
schema version. A
SQL store reads the binary column only. A row whose binary column is NULL
fails with `SqlStoreError::Decode` and loads no session, whatever its text
column holds; so does a row in any other encoding or shape. A row that does
not decode is read once more for its version alone. Where that is below the
current one, the store hands it up, and the session layer refuses the row, as
it does one that decodes and is below it (see *Schema migration*).

`LegacyBlobs` does not apply to a session: a stored session is opened in
the current sealed form only (`axess.session.v2`, bound to the session's
key), whatever the policy says. The policy decides whether a blob without
the current format marker is read for device rows and factor secrets (one
sealed before row binding, a 0.11.0 device format, an OTP secret still in
plain text), and never how the session inside a blob is encoded.

## A session stored as JSON

A JSON row, plain or sealed, from the 0.1.x line or a hand-written tool,
is refused: its load fails with `SqlStoreError::Decode` and its user signs
in again. There is no conversion step. Delete the session rows that do not
load, or let them expire with their TTL.

## rkyv

The `rkyv` features of `axess`, `axess-core`, `axess-events`, `axess-identity` and
`axess-strings` derive archive implementations on the ids, the events and
the types of an audit event. No store of the library writes or reads rkyv:
the derives serve an application that encodes these types itself, as the
documentation of `RichAuthnEvent` shows for an analytics stream.

## Where it lives

- `axess-core/src/session/storage/session_codec.rs` and its tests in
  `axess-core/src/session/storage/session_codec/`
- `axess-core/src/session/legacy_blobs.rs`
- `fuzz/fuzz_targets/session_data_msgpack.rs`, which holds the decoder to
  arbitrary input and to a round trip
