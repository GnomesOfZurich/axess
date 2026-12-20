//! Where openidconnect hands the provider a chrono value, and where the
//! provider hands it one: the clock its ID-token verifier reads, and the
//! lifetime, `exp - iat`, of a verified ID token. Both crossings are made
//! here, so no other file of the crate names chrono
//! (`scripts/check-chrono-edges.sh`).

use super::provider::OAuthProviderConfig;
use axess_clock::Timestamp;

impl OAuthProviderConfig {
    /// The provider's clock as the closure openidconnect's ID-token
    /// verifier reads, so `exp` and `iat` checks follow the injected
    /// clock instead of the wall clock. The verifier takes the time as a
    /// chrono value, so the reading is converted here.
    pub(super) fn time_fn(
        &self,
    ) -> impl Fn() -> chrono::DateTime<chrono::Utc> + Send + Sync + 'static {
        let clock = self.clock.clone();
        move || chrono_time(clock.now())
    }
}

/// The lifetime of a verified ID token, `exp - iat`, in whole seconds of
/// the exact difference, truncated toward zero.
///
/// A NumericDate may carry a fraction, which openidconnect keeps, so the
/// difference is taken before the seconds are: 1000.9 to 1001.1 is a
/// lifetime of 0 s, not 1 s. Each claim lies within chrono's range, some
/// 262,000 years either side of the epoch, and a chrono `TimeDelta` spans
/// far more, so the difference cannot overflow.
pub(super) fn id_token_lifetime(claims: &openidconnect::core::CoreIdTokenClaims) -> i64 {
    claims
        .expiration()
        .signed_duration_since(claims.issue_time())
        .num_seconds()
}

/// A reading as the chrono value openidconnect takes. A `Timestamp` and a
/// chrono `DateTime<Utc>` have the same range, so every reading converts.
/// Were one not to, chrono's latest value stands in, at which every token
/// has expired.
fn chrono_time(at: Timestamp) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(at.unix_seconds(), at.subsec_nanos())
        .unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reading_is_the_same_instant_as_the_chrono_value_the_verifier_takes() {
        let at = Timestamp::new(1_700_000_000, 250_000_000).unwrap();
        let converted = chrono_time(at);
        assert_eq!(converted.timestamp(), 1_700_000_000);
        assert_eq!(converted.timestamp_subsec_nanos(), 250_000_000);
        // The two ranges have the same ends, so the fallback is never taken.
        assert_eq!(
            chrono_time(Timestamp::MAX),
            chrono::DateTime::<chrono::Utc>::MAX_UTC
        );
        assert_eq!(
            chrono_time(Timestamp::MIN),
            chrono::DateTime::<chrono::Utc>::MIN_UTC
        );
        assert_eq!(
            chrono_time(Timestamp::UNIX_EPOCH),
            chrono::DateTime::<chrono::Utc>::UNIX_EPOCH
        );
    }

    fn claims(iat: i64, exp: i64) -> openidconnect::core::CoreIdTokenClaims {
        claims_at((iat, 0), (exp, 0))
    }

    /// Claims whose `iat` and `exp` are (seconds, nanoseconds): a NumericDate
    /// may carry a fraction, which openidconnect keeps.
    fn claims_at(iat: (i64, u32), exp: (i64, u32)) -> openidconnect::core::CoreIdTokenClaims {
        openidconnect::IdTokenClaims::new(
            openidconnect::IssuerUrl::new("https://idp.example".to_string()).unwrap(),
            vec![openidconnect::Audience::new("example-api".to_string())],
            chrono::DateTime::from_timestamp(exp.0, exp.1).unwrap(),
            chrono::DateTime::from_timestamp(iat.0, iat.1).unwrap(),
            openidconnect::StandardClaims::new(openidconnect::SubjectIdentifier::new(
                "alice".to_string(),
            )),
            openidconnect::EmptyAdditionalClaims {},
        )
    }

    #[test]
    fn the_lifetime_is_exp_less_iat_in_seconds() {
        assert_eq!(
            id_token_lifetime(&claims(1_700_000_000, 1_700_000_120)),
            120
        );
        assert_eq!(id_token_lifetime(&claims(1_700_000_000, 1_700_000_000)), 0);
        // An `exp` before `iat` is a negative lifetime, which the FAPI cap
        // refuses.
        assert_eq!(
            id_token_lifetime(&claims(1_700_000_120, 1_700_000_000)),
            -120
        );
    }

    /// Fractional `iat` and `exp` give the whole seconds of their exact
    /// difference, not the difference of their whole seconds: 0.2 s is not
    /// a lifetime of one second, and 300.2 s is not one of 301.
    #[test]
    fn the_lifetime_of_fractional_claims_is_their_exact_difference_truncated() {
        assert_eq!(
            id_token_lifetime(&claims_at((1000, 900_000_000), (1001, 100_000_000))),
            0
        );
        assert_eq!(
            id_token_lifetime(&claims_at((1000, 900_000_000), (1301, 100_000_000))),
            300
        );
        assert_eq!(
            id_token_lifetime(&claims_at((1001, 100_000_000), (1000, 900_000_000))),
            0
        );
    }
}
