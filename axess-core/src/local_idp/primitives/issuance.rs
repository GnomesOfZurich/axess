//! The issuance audit hook a mint reports to, and the lifetime cap a mint is
//! checked against before it is signed.

use axess_clock::{SignedDuration, Timestamp};
use jsonwebtoken::Algorithm;
use std::time::Duration;

use super::MintClaims;

// ── Issuance audit hook ──────────────────────────────────────────────────────

/// One mint, as an [`IssuanceListener`] sees it.
///
/// The signed JWT is not included: to record per-token state, set
/// [`MintClaims::with_jwt_id`] and key on `claims.jwt_id`. The event borrows
/// the issuer's state, so copy what you need inside
/// [`IssuanceListener::on_mint`].
#[derive(Debug)]
pub struct IssuanceEvent<'a> {
    /// `iss` claim: the configured issuer.
    pub issuer: &'a str,
    /// JWT header `kid`: the signing key's id.
    pub key_id: &'a str,
    /// JWT header `alg`: the signing algorithm in effect.
    pub algorithm: Algorithm,
    /// Caller-supplied claim set (sub, aud, exp, nbf, iat, jti, custom).
    pub claims: &'a MintClaims,
}

/// Callback after every successful mint: an audit log in production, a
/// recorder in tests.
///
/// The listener fires **after** the token is signed but **before**
#[cfg_attr(
    feature = "testing",
    doc = "[`LocalIdpFixture::mint`](crate::testing::local_idp::LocalIdpFixture::mint)"
)]
#[cfg_attr(not(feature = "testing"), doc = "`LocalIdpFixture::mint`")]
/// returns. Mints that violate the fixture's
#[cfg_attr(
    feature = "testing",
    doc = "[`with_max_ttl`](crate::testing::local_idp::LocalIdpFixture::with_max_ttl)"
)]
#[cfg_attr(not(feature = "testing"), doc = "`with_max_ttl`")]
/// cap panic before reaching the listener, so the listener only sees mints
/// the fixture actually issued.
///
/// Implement this trait directly for custom recording shapes, or use
/// the included
#[cfg_attr(
    feature = "testing",
    doc = "[`MockIssuanceListener`](crate::testing::local_idp::MockIssuanceListener)"
)]
#[cfg_attr(not(feature = "testing"), doc = "`MockIssuanceListener`")]
/// for the common "capture everything, assert later" pattern.
pub trait IssuanceListener: Send + Sync {
    /// Called once per successful mint, inside the mint call. Keep it fast
    /// and free of panics.
    fn on_mint(&self, event: &IssuanceEvent<'_>);
}

/// Why [`enforce_max_ttl_fallible`] refused a claim set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TtlRefusal {
    /// The lifetime `exp - now` is over the cap.
    Exceeds {
        /// The computed lifetime.
        observed: SignedDuration,
        /// The configured cap.
        max: Duration,
    },
    /// The cap or the claim set cannot produce a usable token.
    Invalid(crate::local_idp::LifetimeFault),
}

/// Panics if the claim set is refused by [`enforce_max_ttl_fallible`]: its
/// lifetime `exp - now` exceeds `max_ttl`, `max_ttl` is of no time, the
/// token has already expired, or `nbf` is not before `exp`.
/// Called from
/// [`LocalIdpFixture::mint_with_header_at`](crate::testing::local_idp::LocalIdpFixture::mint_with_header_at)
/// when the fixture has a TTL policy configured. The lifetime is measured
/// from the supplied `now`, never from a caller-supplied `iat`, so a
/// future-dated `iat` cannot shrink it.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn enforce_max_ttl(claims: &MintClaims, max_ttl: Duration, now: Timestamp) {
    match enforce_max_ttl_fallible(claims, max_ttl, now) {
        Ok(()) => {}
        Err(TtlRefusal::Exceeds { observed, max }) => panic!(
            "LocalIdpFixture::mint refusing token with lifetime {observed} \
             exceeding the fixture's max_ttl of {}. \
             Set MintClaims.expires_at within the cap or relax the policy \
             via `with_max_ttl`.",
            crate::local_idp::errors::cap_text(max),
        ),
        Err(TtlRefusal::Invalid(fault)) => {
            panic!("LocalIdpFixture::mint refusing an invalid lifetime: {fault}")
        }
    }
}

/// Returns the refusal if the claim set's lifetime exceeds `max_ttl`
/// ([`TtlRefusal::Exceeds`]), or the cap is of no time, the token has
/// already expired (`exp <= now`), or `nbf` is not before `exp`
/// ([`TtlRefusal::Invalid`]), each time in whole seconds, as the token states
/// it.
/// Production-side counterpart to [`enforce_max_ttl`];
/// `LocalIdp::mint` surfaces these as `IssuanceError::LifetimeExceedsCap`
/// and `IssuanceError::InvalidLifetime` rather than panicking. Reference time
/// is the supplied `now`
/// (typically `Clock::now()`); the fixture's variant takes the same
/// `now` through its `_at` mint methods.
pub(crate) fn enforce_max_ttl_fallible(
    claims: &MintClaims,
    max_ttl: Duration,
    now: Timestamp,
) -> Result<(), TtlRefusal> {
    use crate::local_idp::LifetimeFault;
    // Measured from NOW, not from a caller-supplied `issued_at`: a future-dated
    // `iat` would otherwise shrink the apparent lifetime under the cap while
    // the token stays valid for the whole span.
    let lifetime = claims.expires_at.since(now);
    // A cap of no time admits nothing; a token that is already expired, or
    // whose `nbf` is not before its `exp`, is never valid. Each is a refusal,
    // not a mint that only looks within the cap. The times are compared as
    // the token states them, in whole seconds.
    if max_ttl.is_zero() {
        return Err(TtlRefusal::Invalid(LifetimeFault::ZeroCap));
    }
    let expires = claims.expires_at.unix_seconds();
    if expires <= now.unix_seconds() {
        return Err(TtlRefusal::Invalid(LifetimeFault::AlreadyExpired));
    }
    if claims
        .not_before
        .is_some_and(|nbf| nbf.unix_seconds() >= expires)
    {
        return Err(TtlRefusal::Invalid(LifetimeFault::NotBeforeAfterExpiry));
    }
    // The lifetime is positive here, so its size is the lifetime.
    if lifetime.unsigned_abs() <= max_ttl {
        Ok(())
    } else {
        Err(TtlRefusal::Exceeds {
            observed: lifetime,
            max: max_ttl,
        })
    }
}
