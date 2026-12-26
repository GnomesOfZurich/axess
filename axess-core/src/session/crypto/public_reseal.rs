//! The public seal as 0.20.0 made it, read to be sealed again.
//!
//! The blob is `nonce || ciphertext`, as
//! [`SessionCrypto::encrypt_with_aad`] writes it, but sealed under the
//! configured key itself rather than under the key expanded from it.

use super::{CryptoError, DirectKeys, NONCE_LEN, SessionCrypto, TAG_LEN, open_under};

impl SessionCrypto {
    /// What to store in place of `data`, which
    /// [`encrypt_with_aad`](Self::encrypt_with_aad) sealed with the same
    /// `aad`: the same plaintext sealed under the current key, or `None` when
    /// `data` is that already. One step of the sweep an application runs over
    /// the blobs it sealed itself, for an upgrade from a release up to
    /// 0.20.0, which sealed them under the configured key itself, or after a
    /// key rotation.
    ///
    /// Write the answer on the condition that the row still holds `data`. The
    /// sweep can then run beside serving nodes, be stopped at any row and run
    /// again: a blob already moved answers `None`.
    ///
    /// ```
    /// use axess_core::session::SessionCrypto;
    ///
    /// # fn example(old_key: [u8; 32], new_key: [u8; 32]) -> Result<(), axess_core::session::CryptoError> {
    /// let mut stored = SessionCrypto::new(old_key).encrypt_with_aad(b"app.v1", b"payload")?;
    ///
    /// let crypto = SessionCrypto::new(new_key).with_previous_key(old_key);
    /// if let Some(resealed) = crypto.reseal_with_aad(b"app.v1", &stored)? {
    ///     stored = resealed;
    /// }
    /// assert_eq!(crypto.reseal_with_aad(b"app.v1", &stored)?, None);
    /// assert_eq!(crypto.decrypt_with_aad(b"app.v1", &stored)?, b"payload");
    /// # Ok(())
    /// # }
    /// # let [old_key, new_key] = [1, 2].map(|first| std::array::from_fn(|i| first + i as u8));
    /// # example(old_key, new_key).unwrap();
    /// ```
    ///
    /// # Errors
    ///
    /// [`CryptoError::Failed`] when `data` opens under no configured key with
    /// this `aad`, and for an empty `aad`, which no seal is made with.
    pub fn reseal_with_aad(&self, aad: &[u8], data: &[u8]) -> Result<Option<Vec<u8>>, CryptoError> {
        if aad.is_empty() {
            return Err(CryptoError::Failed);
        }
        let plaintext = match self.open_public_seal_of_0_20(aad, data) {
            Some(plaintext) => plaintext,
            None => match self.decrypt_with_aad_reporting(aad, data, DirectKeys::Public)? {
                (_, false) => return Ok(None),
                (plaintext, true) => plaintext,
            },
        };
        self.encrypt_with_aad(aad, &plaintext).map(Some)
    }

    /// The plaintext of a blob sealed under the configured key itself, the
    /// current one or the previous one, or `None`.
    pub(super) fn open_public_seal_of_0_20(&self, aad: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        if data.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, ciphertext) = data.split_at(NONCE_LEN);
        [Some(&self.current), self.previous.as_ref()]
            .into_iter()
            .flatten()
            .find_map(|ring| open_under(&ring.configured.0, nonce, aad, ciphertext))
    }
}
