//! The seal and the two opens of the row-bound formats, compiled where
//! [`BoundFormat`] is.
//!
//! [`SessionCrypto::seal_bound`] writes the current form of a
//! [`BoundFormat`]. [`SessionCrypto::open_current`] reads that form and
//! nothing else, and is what the session stores use.
//! [`SessionCrypto::open_bound`] also reads the earlier forms the
//! [`LegacyBlobs`](super::LegacyBlobs) policy allows, and is what the
//! device stores use.
//!
//! Both opens also read the per-record-subkey layout as an earlier release
//! sealed it, with its subkeys derived under the configured key itself
//! rather than under the derivation key expanded from it. Such a blob is
//! bound to its row as the current layout is, so it is read under every
//! legacy policy and flagged stale, and the caller re-seals it.

#[cfg(any(
    test,
    all(
        feature = "device",
        any(
            feature = "sqlite",
            feature = "sqlite-unbundled",
            feature = "postgres",
            feature = "mysql",
            feature = "valkey"
        )
    )
))]
use super::{Binding, DirectKeys};
use super::{BoundFormat, CryptoError, Opened, RingKey, SessionCrypto, subkey};
use crate::session::hmac::HmacSha256;

/// Which key of a ring a per-record subkey was derived under.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Subkeys {
    /// The derivation key expanded from the configured key: what this
    /// release seals under.
    Separated,
    /// The configured key itself, as an earlier release derived them.
    Earlier,
}

impl Subkeys {
    /// The ring key's subkey HMAC for this derivation, keyed.
    fn keyed(self, ring: &RingKey) -> &HmacSha256 {
        match self {
            Self::Separated => &ring.derivation,
            Self::Earlier => &ring.earlier_derivation,
        }
    }
}

impl SessionCrypto {
    /// Open a subkeyed body under the current key, then the previous key,
    /// with its subkeys derived as `subkeys` says. A body shorter than a salt
    /// and a tag was never sealed and is refused before either key is tried.
    /// A body of the earlier derivation is stale under either key.
    fn open_subkeyed(
        &self,
        aad: &[u8],
        body: &[u8],
        subkeys: Subkeys,
    ) -> Result<Opened, CryptoError> {
        if body.len() < subkey::MIN_BODY_LEN {
            tracing::warn!("refusing a blob too short to have been sealed");
            return Err(CryptoError);
        }
        if let Ok(plaintext) = subkey::open(subkeys.keyed(&self.current), aad, body) {
            return Ok(Opened {
                plaintext,
                stale: subkeys == Subkeys::Earlier,
                #[cfg(any(
                    test,
                    all(
                        feature = "device",
                        any(
                            feature = "sqlite",
                            feature = "sqlite-unbundled",
                            feature = "postgres",
                            feature = "mysql",
                            feature = "valkey"
                        )
                    )
                ))]
                binding: Binding::Current,
            });
        }
        if let Some(prev) = &self.previous
            && let Ok(plaintext) = subkey::open(subkeys.keyed(prev), aad, body)
        {
            tracing::debug!("blob opened with the previous (rotated) key");
            self.metrics.encryption_key_fallback();
            return Ok(Opened {
                plaintext,
                stale: true,
                #[cfg(any(
                    test,
                    all(
                        feature = "device",
                        any(
                            feature = "sqlite",
                            feature = "sqlite-unbundled",
                            feature = "postgres",
                            feature = "mysql",
                            feature = "valkey"
                        )
                    )
                ))]
                binding: Binding::Current,
            });
        }
        tracing::warn!("blob decryption failed with the configured keys");
        Err(CryptoError)
    }

    /// A blob in `format`'s earlier direct layout: the plain marker, then a
    /// seal under the configured key itself with a random nonce. For tests
    /// that plant what a release before the per-record subkey wrote.
    #[cfg(test)]
    pub(crate) fn seal_direct_layout(
        &self,
        format: BoundFormat,
        row_id: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut out = format.magic.to_vec();
        out.extend_from_slice(&self.seal_as_earlier_release(&format.aad(row_id), plaintext)?);
        Ok(out)
    }

    /// A blob in `format`'s per-record-subkey layout as an earlier release
    /// sealed it: the earlier marker, then a salt and a seal under a subkey
    /// derived with the configured key itself. For tests that plant what
    /// such a release wrote.
    #[cfg(test)]
    pub(crate) fn seal_bound_as_earlier_release(
        &self,
        format: BoundFormat,
        row_id: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut out = format.earlier_subkeyed_magic().to_vec();
        out.extend_from_slice(
            &subkey::seal(
                &self.current.earlier_derivation,
                &*self.rng,
                &format.aad(row_id),
                plaintext,
            )
            .map_err(|_| CryptoError)?,
        );
        Ok(out)
    }

    /// Encrypt `plaintext` bound to `row_id`: `magic' || salt || ciphertext`
    /// under a subkey derived for this record from the derivation key, with
    /// AAD `label || 0x00 || row_id` (see [`BoundFormat`] and the module
    /// documentation).
    pub(crate) fn seal_bound(
        &self,
        format: BoundFormat,
        row_id: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let marker = format.subkeyed_magic();
        let body = subkey::seal(
            &self.current.derivation,
            &*self.rng,
            &format.aad(row_id),
            plaintext,
        )
        .map_err(|_| CryptoError)?;
        let mut out = Vec::with_capacity(marker.len() + body.len());
        out.extend_from_slice(&marker);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Open a blob sealed in `format`'s current layout for `row_id`, under the
    /// current key and then the previous one, or in that layout as an
    /// earlier release sealed it (flagged stale). Any other blob is refused,
    /// whatever the legacy policy says.
    ///
    /// The session stores open a row through this and never through
    /// [`open_bound`](Self::open_bound). A deployment may set
    /// [`LegacyBlobs::Accept`] on the one `SessionCrypto` it shares with its
    /// device rows, and under `open_bound` a blob without a binding then
    /// opens under any row id, which for a session is the row swap the
    /// binding exists to refuse. Here the refusal holds for every policy,
    /// because the policy is never read: a blob that does not start with the
    /// format's marker is refused before a key is tried, and one that does
    /// must authenticate under `label || 0x00 || row_id`, which only a blob
    /// sealed for this row does.
    pub(crate) fn open_current(
        &self,
        format: BoundFormat,
        row_id: &[u8],
        data: &[u8],
    ) -> Result<Opened, CryptoError> {
        if let Some(body) = data.strip_prefix(&format.subkeyed_magic()[..]) {
            return self.open_subkeyed(&format.aad(row_id), body, Subkeys::Separated);
        }
        let Some(body) = data.strip_prefix(&format.earlier_subkeyed_magic()[..]) else {
            tracing::warn!("refusing a blob that is not in the current sealed form");
            return Err(CryptoError);
        };
        self.open_subkeyed(&format.aad(row_id), body, Subkeys::Earlier)
    }

    /// Open a blob for `row_id`, reading the earlier forms the legacy policy
    /// allows. For the device stores; a session is opened with
    /// [`open_current`](Self::open_current).
    ///
    /// A blob that starts with the current format's marker is tried under
    /// that format's AAD. A blob that starts with the marker of one of the
    /// `earlier` formats is tried under that format's AAD and the row id it
    /// paired with (an earlier release derived the id differently), and is
    /// flagged `stale` and `legacy`. A blob with none of these markers is a
    /// pre-binding blob, tried under the empty AAD and flagged the same way.
    ///
    /// The earlier direct layout of the current format (the configured key
    /// used directly) counts as a legacy blob too. A legacy blob is tried
    /// under the configured key itself only: nothing sealed with the public
    /// [`encrypt_with_aad`](Self::encrypt_with_aad), whose key is a key of
    /// its own, opens as a row. The current layout as an earlier release
    /// sealed it is not a legacy blob: it is bound to its row, and is read
    /// under every policy.
    ///
    /// All three kinds are refused unless the crypto's
    /// [`LegacyBlobs`] policy reads them. Under a policy that reads them, a
    /// blob whose first four bytes happen to equal a marker (of any layout
    /// of the current format) but which does not open under that format (a
    /// pre-binding nonce is random, so this is about three blobs in 2^32) is
    /// tried under the empty AAD as a whole. That cannot open a smuggled
    /// marked blob: the marker and the nonce that follow it would have to
    /// authenticate under the empty AAD. Under a policy that refuses them the
    /// ambiguous blob is refused, which fails closed.
    #[cfg(any(
        test,
        all(
            feature = "device",
            any(
                feature = "sqlite",
                feature = "sqlite-unbundled",
                feature = "postgres",
                feature = "mysql",
                feature = "valkey"
            )
        )
    ))]
    pub(crate) fn open_bound(
        &self,
        format: BoundFormat,
        row_id: &[u8],
        earlier: &[(BoundFormat, Vec<u8>)],
        data: &[u8],
    ) -> Result<Opened, CryptoError> {
        let legacy_readable = self.legacy_blobs_readable();
        let subkeyed = [
            (format.subkeyed_magic(), Subkeys::Separated),
            (format.earlier_subkeyed_magic(), Subkeys::Earlier),
        ];
        if let Some((body, subkeys)) = subkeyed
            .iter()
            .find_map(|(marker, subkeys)| Some((data.strip_prefix(&marker[..])?, *subkeys)))
        {
            // A failure is final unless legacy blobs are still read: a legacy
            // blob's random nonce can begin with this marker too.
            match self.open_subkeyed(&format.aad(row_id), body, subkeys) {
                Ok(opened) => return Ok(opened),
                Err(error) if !legacy_readable => return Err(error),
                Err(_) => {}
            }
        } else if let Some(body) = data.strip_prefix(&format.magic[..]) {
            // The earlier layout of the current format: the key used
            // directly. It is a legacy blob like the earlier formats, read
            // only while legacy blobs are, and stale so that it is re-sealed
            // under a subkey. It is tried under the configured key alone:
            // the public `encrypt_with_aad` seals under a key of its own, so
            // output an application made with an AAD it did not fully
            // control never opens as a row, under any policy.
            // A failure here is final unless legacy blobs are still read,
            // because a legacy blob's random nonce can begin with this
            // marker (about one in 2^32), and then it is tried as one below.
            if !legacy_readable {
                tracing::warn!(
                    "refusing a blob in the earlier direct layout (legacy blobs are not read)"
                );
                return Err(CryptoError);
            }
            match self.decrypt_with_aad_reporting(&format.aad(row_id), body, DirectKeys::Earlier) {
                Ok((plaintext, _)) => {
                    return Ok(Opened {
                        plaintext,
                        stale: true,
                        binding: Binding::Current,
                    });
                }
                Err(error) if !legacy_readable => return Err(error),
                Err(_) => {}
            }
        } else {
            for (old, old_id) in earlier {
                if let Some(body) = data.strip_prefix(&old.magic[..]) {
                    if !legacy_readable {
                        tracing::warn!(
                            "refusing a blob in an earlier row-bound format (legacy blobs are not read)"
                        );
                        return Err(CryptoError);
                    }
                    if let Ok((plaintext, _)) =
                        self.decrypt_with_aad_reporting(&old.aad(old_id), body, DirectKeys::Earlier)
                    {
                        return Ok(Opened {
                            plaintext,
                            stale: true,
                            binding: Binding::Earlier,
                        });
                    }
                }
            }
        }
        if !legacy_readable {
            tracing::warn!("refusing a blob without a row binding (legacy blobs are not read)");
            return Err(CryptoError);
        }
        Ok(Opened {
            plaintext: self.decrypt_unbound(data)?,
            stale: true,
            binding: Binding::Unbound,
        })
    }
}
