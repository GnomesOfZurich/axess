//! The HOTP computation (RFC 4226) that both [`hotp`](crate::hotp) and
//! [`totp`](crate::totp) stand on: RFC 6238 is this function applied to a
//! time step.

/// The HMAC algorithm used for HOTP code generation.
///
/// Defaults to SHA-1 per RFC 4226. SHA-256 and SHA-512 variants are supported
/// as extensions (commonly used in OATH-compliant tokens).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HotpAlgorithm {
    /// HMAC-SHA-1 (RFC 4226, 20-byte digest).
    #[default]
    Sha1,
    /// HMAC-SHA-256 (32-byte digest).
    Sha256,
    /// HMAC-SHA-512 (64-byte digest).
    Sha512,
}

/// The HOTP code per RFC 4226 as a number below `10^digits`.
///
/// 1. HMAC(secret, counter_be_bytes) → digest (length depends on algorithm)
/// 2. Dynamic truncation → 31-bit integer
/// 3. Modulo 10^digits
///
/// Supports SHA-1 (RFC 4226), SHA-256, and SHA-512 variants.
pub(crate) fn hotp_value(
    secret: &[u8],
    counter: u64,
    digits: usize,
    algorithm: HotpAlgorithm,
) -> u64 {
    use hmac::{Hmac, KeyInit, Mac};

    // Compute HMAC with the selected algorithm and extract truncated code.
    // Each branch performs: HMAC → dynamic truncation → zeroize digest.
    let binary = match algorithm {
        HotpAlgorithm::Sha1 => {
            let mut mac =
                Hmac::<sha1::Sha1>::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(&counter.to_be_bytes());
            let mut result = mac.finalize().into_bytes();
            truncate_and_wipe(result.as_mut_slice())
        }
        HotpAlgorithm::Sha256 => {
            let mut mac =
                Hmac::<sha2::Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(&counter.to_be_bytes());
            let mut result = mac.finalize().into_bytes();
            truncate_and_wipe(result.as_mut_slice())
        }
        HotpAlgorithm::Sha512 => {
            let mut mac =
                Hmac::<sha2::Sha512>::new_from_slice(secret).expect("HMAC accepts any key length");
            mac.update(&counter.to_be_bytes());
            let mut result = mac.finalize().into_bytes();
            truncate_and_wipe(result.as_mut_slice())
        }
    };

    // The modulus is a u64. `binary` is at most a 31-bit integer (top bit
    // stripped by `& 0x7f` during Dynamic Truncation, RFC 4226 §5.3), so
    // it always fits in u32; but `10^digits` for `digits = 10` overflows
    // u32 (10^10 > 2^32). In u64 the full `MAX_HOTP_DIGITS = 10` range
    // works without panicking on the boundary.
    let modulus: u64 = 10u64.pow(digits as u32);
    u64::from(binary) % modulus
}

/// The dynamic truncation of RFC 4226 section 5.3: the four bytes at the
/// offset the digest's last four bits name, big-endian, without the top
/// bit. The digest is wiped once it is read.
fn truncate_and_wipe(digest: &mut [u8]) -> u32 {
    use zeroize::Zeroize;

    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    digest.zeroize();
    value
}
