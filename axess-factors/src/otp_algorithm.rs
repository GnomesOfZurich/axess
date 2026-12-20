//! [`OtpAlgorithm`]: the storage-shape HMAC algorithm tag shared by
//! `TotpConfig` (`totp` feature) and `HotpConfig` (`hotp` feature), and
//! compiled with either, since nothing else uses it.
//!
//! It is distinct from the verifier-internal `TotpAlgorithm` and
//! `HotpAlgorithm`, the per-verifier algorithm tags (one with `SHA1`
//! casing, the other with `Sha1` casing). This enum is the storage shape
//! that round-trips through `FactorConfig` and the adopter-facing JSON.

use serde::{Deserialize, Serialize};

/// The HMAC algorithm used for OTP generation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum OtpAlgorithm {
    /// HMAC-SHA1: the only algorithm guaranteed by RFC 6238 for interop.
    #[default]
    Sha1,
    /// HMAC-SHA256: supported by most modern authenticator apps.
    Sha256,
    /// HMAC-SHA512: supported by some authenticators.
    Sha512,
}
