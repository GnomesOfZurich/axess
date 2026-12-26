//! The per-record-subkey layout as 0.20.0 sealed it, read by the re-seal of
//! stored rows alone.
//!
//! The blob is `earlier marker || salt || ciphertext`, bound to its row as
//! the current layout is, but its subkey is derived under the configured key
//! itself rather than under the derivation key expanded from it. No load
//! opens it: the stores' `reseal_earlier_rows` does, to write the row in the
//! current layout.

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
use super::Binding;
use super::{BoundFormat, CryptoError, Opened, RingKey, SessionCrypto, subkey};
use crate::session::hmac::new_signer;

impl SessionCrypto {
    /// Open a blob that carries `format`'s earlier marker for `row_id`,
    /// under the current key and then the previous one, or `None` for a blob
    /// without that marker. What opens is stale.
    pub(crate) fn open_earlier(
        &self,
        format: BoundFormat,
        row_id: &[u8],
        data: &[u8],
    ) -> Option<Result<Opened, CryptoError>> {
        let body = data.strip_prefix(&format.earlier_subkeyed_magic()[..])?;
        if body.len() < subkey::MIN_BODY_LEN {
            tracing::warn!("refusing a blob too short to have been sealed");
            return Some(Err(CryptoError::Failed));
        }
        let aad = format.aad(row_id);
        let open = |ring: &RingKey| subkey::open(&new_signer(&*ring.configured.0), &aad, body).ok();
        let plaintext = open(&self.current).or_else(|| {
            let plaintext = open(self.previous.as_ref()?)?;
            self.metrics.encryption_key_fallback();
            Some(plaintext)
        });
        let Some(plaintext) = plaintext else {
            tracing::warn!("blob decryption failed with the configured keys");
            return Some(Err(CryptoError::Failed));
        };
        Some(Ok(Opened {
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
        }))
    }

    /// A blob in `format`'s per-record-subkey layout as 0.20.0 sealed it. For
    /// tests that plant what that release wrote.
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
                &new_signer(&*self.current.configured.0),
                &*self.rng,
                &format.aad(row_id),
                plaintext,
            )
            .map_err(|_| CryptoError::Failed)?,
        );
        Ok(out)
    }
}
