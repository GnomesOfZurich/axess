# Design: a MAC over the security-relevant refresh-token fields

Status: a design, not built. It changes what a stored refresh-token row holds.
The upgrade path, at the end, is not yet chosen.

## The gap

A refresh-token row stores the token's hash and, in plain columns, the fields
that decide what the token may do: user, tenant, expiry, revoked flag,
rotation family, bound device and the time the user last authenticated. The
hash is of a 256-bit random token (keyed with the pepper when one is
configured), so a reader of the table cannot forge a token. The other columns
are not authenticated. A party that can write the table can extend
`expires_at`, clear `revoked`, move a token to another family or device, or
move `authn_time` forward, and the library trusts the row.

## The design

Store a tag in the row and verify it whenever the row is read to make a decision:

- The tag is HMAC-SHA256 under a key derived from the pepper, with its own
  derivation label so the tag key differs from the token-hash key. It covers a
  length-prefixed encoding of the token id, user id, tenant id, token hash,
  issued-at, expires-at, family id, device id and last-authenticated time.
  Issuing a token writes it, and so does rotating one, which stores the child.
- `revoked`, `revoked_reason` and `revoked_at` are outside the tag.
  `revoke_family` and `revoke_device_tokens` mark every matching row in one
  statement (a conditional `UPDATE` in SQL); with the flag tagged, that
  statement would have to recompute each row's tag. So the tag does not catch
  a cleared flag, and neither does the family-reuse rule, which reads the same
  flag. This case stays open.
- A row whose tag does not verify is refused by name and counted, and its
  family is revoked, as on token reuse.
- The tag needs the pepper. A deployment without one keeps the current
  behaviour and gets a warning that rows are unauthenticated.

The column is nullable: a store adds one column and rewrites nothing. Durable
refresh-token stores are the adopter's own (the workspace has the memory store
and the example's), so the column is a change to the adopter's schema.

## Upgrade path

Rows written before the upgrade have no tag. Two options:

1. **Dual read for one release.** An untagged row is accepted and tagged at
   its next rotation. Until then it stays unauthenticated.
2. **Refuse untagged rows at once.** Every refresh token issued before the
   upgrade stops working and its user signs in again.

The first upgrades quietly; the second closes the gap on deployment.
