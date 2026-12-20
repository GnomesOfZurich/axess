//! [`BucketKey`]: a bucket key written into a fixed buffer, so writing the
//! key of a bucket that exists and finding the bucket allocate nothing.

use std::fmt::{self, Write as _};

use sha2::{Digest, Sha256};

use super::keys::{KEPT_PREFIX_LEN, MAX_KEY_LEN, MAX_NATURAL_KEY_LEN};

/// A bucket key, at most [`MAX_KEY_LEN`] bytes, held inline.
///
/// Written from its parts with [`of`](Self::of): a key of at most
/// `MAX_NATURAL_KEY_LEN` bytes is kept as written, and a longer one is cut
/// at a character boundary to `KEPT_PREFIX_LEN` bytes and suffixed with `:`
/// and the lowercase hex SHA-256 of the whole key, so keys that differ only
/// after the cut stay different and a cut key is longer than every key left
/// as written. Only a key past the natural length is hashed.
#[derive(Clone)]
pub(super) struct BucketKey {
    bytes: [u8; MAX_KEY_LEN],
    len: usize,
}

impl BucketKey {
    /// The key `parts` writes, bounded as the type says.
    pub(super) fn of(parts: fmt::Arguments<'_>) -> Self {
        let mut writer = Writer {
            key: Self {
                bytes: [0; MAX_KEY_LEN],
                len: 0,
            },
            digest: None,
        };
        // The writer takes every byte it is given; only the formatting of a
        // part can fail, and the key is then what came before it.
        if writer.write_fmt(parts).is_err() {
            tracing::error!(
                target: "axess::ratelimit",
                "a part of a bucket key failed to format; the key is what was written before it"
            );
        }
        writer.finish()
    }

    /// The key.
    pub(super) fn as_str(&self) -> &str {
        // Written only from `str` pieces, and cut only at a character
        // boundary, so the bytes are UTF-8.
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or_default()
    }
}

impl std::ops::Deref for BucketKey {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for BucketKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for BucketKey {}

impl fmt::Debug for BucketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

impl fmt::Display for BucketKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What [`BucketKey::of`] writes through: the buffer, filled up to its
/// capacity, and once the key is past its natural length, the digest of
/// every byte written.
struct Writer {
    key: BucketKey,
    /// The digest of the whole key, begun once it is past
    /// `MAX_NATURAL_KEY_LEN` bytes.
    digest: Option<Sha256>,
}

impl Writer {
    fn finish(self) -> BucketKey {
        let Writer { mut key, digest } = self;
        let Some(digest) = digest else {
            return key;
        };
        let mut cut = KEPT_PREFIX_LEN.min(key.len);
        // A continuation byte is no character boundary; the byte at the cut
        // is in the buffer, which holds more than the kept prefix.
        while cut > 0 && cut < key.len && key.bytes[cut] & 0xC0 == 0x80 {
            cut -= 1;
        }
        key.bytes[cut] = b':';
        let hex = b"0123456789abcdef";
        for (i, byte) in digest.finalize().iter().enumerate() {
            key.bytes[cut + 1 + 2 * i] = hex[usize::from(byte >> 4)];
            key.bytes[cut + 2 + 2 * i] = hex[usize::from(byte & 0x0f)];
        }
        key.len = cut + 65;
        key
    }
}

impl fmt::Write for Writer {
    fn write_str(&mut self, piece: &str) -> fmt::Result {
        let piece = piece.as_bytes();
        let held = self.key.len;
        match &mut self.digest {
            Some(digest) => digest.update(piece),
            None if held + piece.len() > MAX_NATURAL_KEY_LEN => {
                // Every byte written so far is in the buffer, which holds
                // more than the natural length.
                let mut digest = Sha256::new();
                digest.update(&self.key.bytes[..held]);
                digest.update(piece);
                self.digest = Some(digest);
            }
            None => {}
        }
        let room = MAX_KEY_LEN - held;
        let kept = piece.len().min(room);
        self.key.bytes[held..held + kept].copy_from_slice(&piece[..kept]);
        self.key.len = held + kept;
        Ok(())
    }
}
