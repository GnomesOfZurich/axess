# Design: absolute times in the sealed session blob

Status: a design, not built. It changes what a stored session row holds.
The upgrade path, at the end, is not yet chosen.

## The gap

A session row is one sealed blob. The seal binds the blob to the row's
identity (the session's key, as additional authenticated data), so a blob
cannot be moved to another row. It does not bind the expiry: the idle expiry
lives outside the seal, in the row's expiry column or the key's expiry. The
sealed data holds the time of authentication, against which the layer enforces
the absolute age cap (seven days by default), and the time of the last write.

A party that can write the store, or restore an old backup of it, can
therefore do two things and the blob still opens:

- extend a row's idle life, up to the age cap for an authenticated session,
  by rewriting the expiry beside an untouched blob;
- put back a blob that was revoked and deleted.

## The design

Add two absolute instants to the sealed envelope and enforce them when the blob
is opened:

- `created_at` and `expires_at`, in epoch seconds, written by `SessionCodec`
  when it seals. They are bound into the additional authenticated data after
  the row id, each length-prefixed so two different triples cannot share one
  byte string.
- On load, the codec builds the additional authenticated data from the row
  id and the two times in the blob header, opens the blob, and refuses the
  session when `expires_at` is not after the codec's clock. The expiry column
  and the key's expiry stay as a cleanup hint; the sealed value decides.
- A save that slides the idle window seals a new blob with the new
  `expires_at`. `created_at` never changes after the first seal, so a lifetime
  cap for sessions that never authenticate can be checked against it.

The blob header grows by sixteen bytes and carries a new format marker, which
the codec's existing marker logic tells apart.

## Upgrade path

Blobs sealed today carry no times. Two options:

1. **Dual read for one release.** The codec reads a blob without the new
   marker under the current additional authenticated data, takes the row's
   expiry column as the expiry, and re-seals the blob in the new format at the
   row's next write. Until then the gap stays open for that row. No user signs
   in again.
2. **Refuse old blobs at once.** Every session sealed before the upgrade reads
   as a decryption failure and its user signs in again. The gap closes on
   deployment.

Sessions follow the second option today. A session is read only in the
current sealed form; `LegacyBlobs` applies to device rows and factor secrets,
not to sessions. The form 0.20.0 sealed, with its record key derived under the
configured key itself (`AXS 0x82`), carries the same row binding and is
refused as well: the stores' `reseal_earlier_rows`, run on 0.21.0 before the
upgrade, brings those rows into the current form (*Schema migration*).
The first option would add a form with different additional authenticated
data, read for one release beside the current one.
