#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! Verifiers and protocol primitives for axess: passwords (Argon2id), TOTP
//! (RFC 6238), HOTP (RFC 4226), email OTP and recovery codes by default, and
//! FIDO2, LDAP, OAuth/OIDC, social login, JWT, mTLS and bearer tokens behind
//! their features.
//!
#![cfg_attr(
    any(
        feature = "totp",
        feature = "hotp",
        feature = "recovery_code",
        feature = "ldap",
        feature = "key-proof",
        feature = "oauth",
        feature = "social"
    ),
    doc = "All comparisons against secret material use [`subtle::ConstantTimeEq`];"
)]
#![cfg_attr(
    not(any(
        feature = "totp",
        feature = "hotp",
        feature = "recovery_code",
        feature = "ldap",
        feature = "key-proof",
        feature = "oauth",
        feature = "social"
    )),
    doc = "All comparisons against secret material use `subtle::ConstantTimeEq`;"
)]
//! in-memory secrets are held in [`zeroize::Zeroizing`] buffers, wiped on
//! drop. The OTP verifiers clamp code length and drift windows to fixed
//! bounds.
//!
//! # Module layout
//!
//! Each factor or protocol is a module behind the feature of the same name
//! (`password`, `totp`, `hotp`, `email_otp`, `recovery_code`, `fido2`,
//! `ldap`, `oauth`, `oidc`, `social`, `jwt`, `mtls`, `bearer`,
//! `outbound_oauth_client` under `outbound-oauth`). The most used types are
//! re-exported at the crate root as well.

// The `testing` feature compiles deterministic clocks and random sources and
// constructors that skip key checks. A release build that links it ships
// those in a production binary, and cargo feature unification lets any one
// dependent switch it on for the whole build, so the build refuses by name.
// `allow-testing-in-release` is the named opt-out for a build that means it.
#[cfg(all(
    feature = "testing",
    not(debug_assertions),
    not(feature = "allow-testing-in-release")
))]
compile_error!(
    "the `testing` feature of axess-factors is enabled in a release build; it ships test doubles in a \
     production binary. Remove the feature from the release build, or enable \
     `allow-testing-in-release` to keep it on purpose."
);

// Each module documents itself in its own file, and no declaration here
// carries a doc comment. With one, the stable compiler resolves the links of
// the module's whole documentation in this scope, while the nightly docs.rs
// builds with resolves the module's own part in the module's scope, so a
// link written for one is broken or redundant in the other.
#[cfg(any(feature = "oauth", feature = "outbound-oauth"))]
pub mod client_assertion;
#[cfg(feature = "email_otp")]
pub mod email_otp;
#[cfg(feature = "fido2")]
pub mod fido2;
#[cfg(not(feature = "fido2"))]
#[path = "fido2.rs"]
pub mod fido2_stub;
#[cfg(not(feature = "fido2"))]
pub use fido2_stub as fido2;
#[cfg(feature = "bearer")]
pub mod bearer;
#[cfg(feature = "egress")]
pub mod egress;
#[cfg(feature = "egress")]
pub(crate) mod endpoint;
pub mod factor_secret;
#[cfg(feature = "jwt")]
pub mod federation;
#[cfg(feature = "hotp")]
pub mod hotp;
#[cfg(any(feature = "oauth", feature = "outbound-oauth"))]
pub(crate) mod http_basic;
#[cfg(feature = "http-body")]
pub mod http_body;
#[cfg(any(feature = "jwt", feature = "oidc"))]
mod iat_window;

#[cfg(any(feature = "oauth", feature = "key-proof"))]
mod htu;
#[cfg(any(feature = "oauth", feature = "key-proof"))]
pub mod jwk_ec;
#[cfg(feature = "jwt")]
pub mod jwt;
#[cfg(feature = "key-proof")]
pub mod key_proof;
#[cfg(feature = "ldap")]
pub mod ldap;
pub mod log_text;
#[cfg(feature = "mtls")]
pub mod mtls;
#[cfg(feature = "oauth")]
pub mod oauth;
#[cfg(feature = "oidc")]
pub mod oidc;
#[cfg(any(feature = "totp", feature = "hotp"))]
pub mod otp_algorithm;
#[cfg(any(feature = "totp", feature = "hotp"))]
mod otp_core;
#[cfg(feature = "outbound-oauth")]
pub mod outbound_oauth_client;
#[cfg(feature = "password")]
pub mod password;
pub mod pkce;
#[cfg(feature = "recovery_code")]
pub mod recovery_code;
#[cfg(any(feature = "jwt", feature = "http-body"))]
pub(crate) mod remote_text;
pub mod secret;
#[cfg(feature = "social")]
pub mod social;
#[cfg(feature = "totp")]
pub mod totp;
#[cfg(any(
    feature = "totp",
    feature = "email_otp",
    feature = "oauth",
    feature = "outbound-oauth"
))]
mod whole_seconds;

#[cfg(all(feature = "password", any(test, feature = "testing")))]
pub use password::breached::BreachCheckOutage;
#[cfg(feature = "password")]
pub use password::breached::{
    BreachCheckError, BreachCheckUnavailable, BreachedPasswordCheck, BreachedPasswordList,
    check_password_breached, count_in_range, range_prefix,
};
#[cfg(feature = "password")]
pub use password::{
    Argon2Cost, Argon2CostError, MAX_PASSWORD_BYTES, NewPasswordError, PasswordConfig,
    PasswordRules, PasswordVerifyError, generate_password_hash, generate_password_hash_with_rng,
    generate_password_salt, hash_new_password, hash_new_password_checked, hash_password_with_salt,
    hash_password_with_salt_and_cost, password_needs_rehash, password_needs_rehash_for,
    verify_password,
};

#[cfg(feature = "hotp")]
pub use hotp::{
    HOTP_LENGTH, HotpAlgorithm, HotpConfig, HotpThrottle, MAX_HOTP_LOOKAHEAD, verify_hotp,
};

#[cfg(feature = "totp")]
pub use totp::{
    TOTP_LENGTH, TOTP_PERIOD, TotpAlgorithm, TotpConfig, TotpVerifyParams, build_totp_uri,
    build_totp_uri_with_algorithm, generate_totp_secret, verify_totp,
};

#[cfg(feature = "email_otp")]
pub use email_otp::{EmailOtpConfig, MAX_EMAIL_OTP_TTL, MIN_EMAIL_OTP_TTL};
#[cfg(feature = "recovery_code")]
pub use recovery_code::{
    GeneratedRecoveryCodes, PepperTooShort, RECOVERY_CODE_ALPHABET, RECOVERY_CODE_COUNT,
    RECOVERY_CODE_LENGTH, RecoveryCodePepper, RecoveryCodesConfig, RecoveryMatch,
    StoredRecoveryCode, generate_recovery_codes, generate_recovery_codes_peppered,
    normalize_recovery_code, verify_recovery_code, verify_recovery_code_rotating,
};

#[cfg(all(feature = "fido2", any(test, feature = "testing")))]
pub use fido2::MockFido2Provider;
#[cfg(feature = "fido2")]
pub use fido2::{
    AttestationCaList, AuthenticationResult, AuthenticatorAttachment, CredentialID,
    DefaultFido2Provider, DiscoverableCredential, DiscoverablePrompt, Fido2Authentication,
    Fido2Credential, Fido2Key, Fido2Options, Fido2Provider, Fido2Registration,
};
pub use fido2::{
    DEFAULT_FIDO2_CEREMONY, DEFAULT_FIDO2_MAX_AUTHN_AGE, Fido2Ceremony, Fido2Config,
    SecurityKeyVerification,
};

#[cfg(all(feature = "ldap", any(test, feature = "testing")))]
pub use ldap::MockLdapProvider;
#[cfg(feature = "ldap")]
pub use ldap::{LdapBindResult, LdapError, LdapGroupSearch, LdapProvider, LdapProviderConfig};

#[cfg(feature = "mtls")]
pub use mtls::{MtlsError, MtlsResolver, SpiffeIdComponents, peek_spiffe};

#[cfg(feature = "oidc")]
pub use oidc::{
    DEFAULT_JWKS_MAX_AGE, Discovery, DiscoveryDocument, JwksCache, MIN_JWKS_REFRESH_INTERVAL,
    OidcError,
};

#[cfg(feature = "bearer")]
pub use bearer::{
    Audience, BearerConfig, BearerError, BearerIssuerConfig, BearerTokenCheck, BearerWorkload,
    JwtVerificationError, MissingBearerToken, validate_bearer_token,
};

#[cfg(feature = "outbound-oauth")]
pub use outbound_oauth_client::{
    ClientAuthMethod, OAuthClientError, OutboundOAuthClient, basic_authorization,
    basic_credentials, expiry_after,
};

#[cfg(any(feature = "totp", feature = "hotp"))]
pub use otp_algorithm::OtpAlgorithm;

pub use factor_secret::{FactorSecret, SealedFactorSecret};
pub use secret::ZeroizedString;

// ── Shared constants ────────────────────────────────────────────────────────

/// Maximum HOTP digit length accepted by verification.
///
/// Axess's custom HOTP impl computes truncation modulo `10^digits` in `u64`,
/// so the full 10-digit range is usable without overflow. Standard codes are
/// 6–8 digits per RFC 4226; the upper bound exists to cap CPU/memory cost
/// from a corrupted or malicious factor config.
#[cfg(feature = "hotp")]
pub(crate) const MAX_HOTP_DIGITS: usize = 10;

/// The fewest digits an HOTP or TOTP code may have (RFC 4226 §5.3, which
/// RFC 6238 inherits): a shorter code is brute-forceable in a handful of
/// attempts, and a length of 0 makes the code "0" match every counter.
#[cfg(any(feature = "hotp", feature = "totp"))]
pub(crate) const MIN_OTP_DIGITS: usize = 6;

/// Maximum TOTP digit length accepted by verification.
///
/// Lower than [`MAX_HOTP_DIGITS`] because RFC 6238 §1.2 allows 6 to 8
/// digits for a TOTP code.
#[cfg(feature = "totp")]
pub(crate) const MAX_TOTP_DIGITS: usize = 8;

/// Minimum acceptable shared-secret length **after** decoding, in bytes.
///
/// RFC 4226 §4 R6: "The length of the shared secret MUST be at least 128
/// bits. This document RECOMMENDs a shared secret length of 160 bits."
/// Verification refuses any secret shorter than this; a buggy enrollment
/// path that persisted a 32-bit secret destroys brute-force resistance and
/// must not be honoured silently. The library's secret generator already
/// produces 20 bytes (160 bits), so this only fires on user error or a
/// migrated legacy config.
#[cfg(any(feature = "hotp", feature = "totp"))]
pub(crate) const MIN_OTP_SECRET_BYTES: usize = 16;
