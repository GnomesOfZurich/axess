//! DPoP verification against a replay store every node shares.
//!
//! [`verify_dpop_proof`] records a proof's `jti` in a [`DpopJtiCache`], and
//! that trait is synchronous, so only a cache in the process can stand
//! behind it: a fleet of resource servers each keeps its own, and a proof
//! accepted by one node is accepted once more by every other. This module
//! runs the same checks and records the `jti` in an asynchronous
//! [`JtiReplayStore`] instead, which a store every node reaches can
//! implement (`ValkeyJtiReplayStore` in axess-core). [`MemoryJtiCache`]
//! implements both traits, so one process can use either path.

use std::sync::Mutex;
use std::time::Duration;

use axess_clock::{SignedDuration, Timestamp};

use super::{
    DpopJtiCache, DpopVerified, DpopVerifyRequest, JtiInsert, MemoryJtiCache, verify_dpop_proof,
};
use crate::jwt::verifier::{JtiReplayError, JtiReplayStore};
use crate::oauth::DpopAlgorithms;
use crate::oauth::OAuthError;

/// What [`verify_dpop_proof_with_store`] checks a proof against: the fields
/// of [`DpopVerifyRequest`] but the replay cache, which the store replaces.
#[derive(Clone, Copy)]
pub struct DpopProofRequest<'a> {
    /// The raw `DPoP` header value (compact JWS).
    pub proof_jwt: &'a str,
    /// HTTP method of the request being protected.
    pub htm: &'a str,
    /// Canonical request URL: scheme, authority and path.
    pub htu: &'a str,
    /// The access token the request carries, for the `ath` check.
    pub access_token: Option<&'a str>,
    /// Maximum allowed clock skew for `iat`, as
    /// [`DpopVerifyRequest::max_iat_skew`] counts it.
    pub max_iat_skew: Duration,
    /// The algorithms a proof may be signed with, as
    /// [`DpopVerifyRequest::algorithms`] reads them.
    pub algorithms: DpopAlgorithms,
}

/// Prints the method, the URL and the skew. The proof and the access token
/// are credentials and print as `***`. The method and the URL are the
/// request's, so the sender's: each is escaped and cut at
/// `REMOTE_VALUE_LOG_BYTES`, as a refusal quotes them.
impl std::fmt::Debug for DpopProofRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopProofRequest")
            .field("proof_jwt", &"***")
            .field(
                "htm",
                &format_args!(
                    "{}",
                    crate::log_text::log_safe(self.htm, super::REMOTE_VALUE_LOG_BYTES)
                ),
            )
            .field(
                "htu",
                &format_args!(
                    "{}",
                    crate::log_text::log_safe(self.htu, super::REMOTE_VALUE_LOG_BYTES)
                ),
            )
            .field("access_token", &self.access_token.map(|_| "***"))
            .field("max_iat_skew", &self.max_iat_skew)
            .field("algorithms", &self.algorithms)
            .finish()
    }
}

/// The namespace DPoP `jti`s are recorded in by
/// [`verify_dpop_proof_with_store`].
const DPOP_JTI_NAMESPACE: &str = "axess.dpop";

/// A cache that accepts every `jti` and keeps the one it was handed, so the
/// checks can run first and the record be made in the shared store after.
struct Deferred(Mutex<Option<(String, Timestamp)>>);

impl DpopJtiCache for Deferred {
    fn try_insert(&self, jti: &str, expires_at: Timestamp) -> bool {
        let mut held = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *held = Some((jti.to_owned(), expires_at));
        true
    }
}

/// [`verify_dpop_proof`] with the `jti` recorded in `store`.
///
/// Every check of [`verify_dpop_proof`] runs first, in its order, so a
/// proof that fails one records nothing. A `jti` the store already holds is
/// refused as a replay, and a store that cannot answer refuses the proof:
/// a replay check that fails open is no check. The entry is kept for the
/// span over which the proof stays acceptable, as the in-process cache
/// keeps it, and is recorded with `axess.dpop:<key thumbprint>:` as its
/// sender, so it shares nothing with what another verifier or another key
/// records. The key is the one the proof carries, which the client chooses
/// and may change with every proof, and the record is made before the
/// application compares it with an access token's `cnf.jkt`. A store that
/// bounds each sender's share therefore bounds one key, not one client: a
/// client that signs each proof with a new key is held only by the store's
/// capacity.
pub async fn verify_dpop_proof_with_store<R: JtiReplayStore>(
    req: DpopProofRequest<'_>,
    now: Timestamp,
    store: &R,
) -> Result<DpopVerified, OAuthError> {
    let deferred = Deferred(Mutex::new(None));
    let verified = verify_dpop_proof(
        DpopVerifyRequest {
            proof_jwt: req.proof_jwt,
            htm: req.htm,
            htu: req.htu,
            access_token: req.access_token,
            max_iat_skew: req.max_iat_skew,
            jti_cache: &deferred,
            algorithms: req.algorithms,
        },
        now,
    )?;
    let held = deferred
        .0
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take();
    let Some((jti, expires_at)) = held else {
        return Err(OAuthError::IdTokenValidation(
            "DPoP proof verified without a `jti` to record; rejecting".to_string(),
        ));
    };
    // At least a second: an entry that expires as it is written records
    // nothing.
    let ttl = Duration::try_from(expires_at.since(now))
        .unwrap_or_default()
        .max(Duration::from_secs(1));
    // Under the verifier's own namespace and the key that signed the proof:
    // a store that other verifiers record into never takes their `jti` for
    // this one's, and one client's `jti` never refuses another's.
    let sender = format!("{DPOP_JTI_NAMESPACE}:{}:", verified.thumbprint);
    match store.check_and_record(&sender, &jti, ttl).await {
        Ok(()) => Ok(verified),
        Err(JtiReplayError::AlreadyUsed(_)) => Err(OAuthError::IdTokenValidation(
            "DPoP `jti` replayed within skew window; rejecting".to_string(),
        )),
        Err(JtiReplayError::SenderFull) => Err(OAuthError::IdTokenValidation(
            "DPoP key presented more proofs than the replay store keeps for one key; rejecting"
                .to_string(),
        )),
        Err(JtiReplayError::Backend(_)) => Err(OAuthError::IdTokenValidation(
            "DPoP replay store could not answer; rejecting".to_string(),
        )),
    }
}

/// The in-process cache as a [`JtiReplayStore`], for a single node: the JWT
/// verifier (`JwtVerifier::with_replay_store`) and
/// [`verify_dpop_proof_with_store`] can use it where a fleet would use a
/// shared store. The entry expires `ttl` after the cache's own clock reads
/// now, and the capacity bound applies as it does to `try_insert`: a full
/// cache refuses rather than forgets a live `jti`, and says so as a store
/// that could not answer ([`JtiReplayError::Backend`]), never as a replay.
impl JtiReplayStore for MemoryJtiCache {
    async fn check_and_record(
        &self,
        sender: &str,
        jti: &str,
        ttl: Duration,
    ) -> Result<(), JtiReplayError> {
        let expires_at = SignedDuration::try_from(ttl)
            .ok()
            .and_then(|ttl| self.clock.now().checked_add(ttl))
            .ok_or_else(|| JtiReplayError::Backend("replay window does not fit a date".into()))?;
        // One entry for the sender and the `jti` joined, as a store with one
        // key per record keys it.
        let record = format!("{sender}{jti}");
        match self.insert(&record, expires_at) {
            JtiInsert::Recorded => Ok(()),
            JtiInsert::Held => Err(JtiReplayError::already_used(&record)),
            // Not a replay: the cache cannot record, so it cannot answer.
            JtiInsert::Full => Err(JtiReplayError::Backend(
                "the in-process replay cache is at its capacity".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests;
