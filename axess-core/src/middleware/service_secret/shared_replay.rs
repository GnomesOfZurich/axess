//! A replay store that the replicas of a signed route share, so a request
//! one replica accepted is refused at every other.

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use axess_factors::jwt::verifier::{JtiReplayError, JtiReplayStore};

use super::CallerName;
use super::rejection::Rejection;

/// The namespace a signed route's records are made in, so a store that
/// another verifier also records into never takes one for the other's.
const NAMESPACE: &str = "axess.service-signature";

/// A [`JtiReplayStore`] with its type erased, so a [`SignedRequests`]
/// holds one whatever store a deployment chose.
///
/// [`SignedRequests`]: super::SignedRequests
trait ErasedStore: Send + Sync + 'static {
    fn records(&self) -> bool;

    fn record<'a>(
        &'a self,
        sender: &'a str,
        jti: &'a str,
        ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<(), JtiReplayError>> + Send + 'a>>;
}

impl<R: JtiReplayStore + 'static> ErasedStore for R {
    fn records(&self) -> bool {
        JtiReplayStore::records(self)
    }

    fn record<'a>(
        &'a self,
        sender: &'a str,
        jti: &'a str,
        ttl: Duration,
    ) -> Pin<Box<dyn Future<Output = Result<(), JtiReplayError>> + Send + 'a>> {
        Box::pin(self.check_and_record(sender, jti, ttl))
    }
}

/// The store a signed route records the requests it accepts in, beside the
/// memory of its own process.
#[derive(Clone)]
pub(super) struct SharedReplay(Arc<dyn ErasedStore>);

impl SharedReplay {
    pub(super) fn new(store: impl JtiReplayStore + 'static) -> Self {
        Self(Arc::new(store))
    }

    /// Whether the store keeps what it is handed. One that does not would
    /// let every replica accept a replay, and is refused when the route is
    /// built.
    pub(super) fn records(&self) -> bool {
        self.0.records()
    }

    /// Record the request `key` that `caller` sent to `audience`, stamped
    /// `stamp` and accepted when the clock read `now`, or say why it is
    /// refused: a replay when the store already holds it, and a store that
    /// cannot answer when it cannot.
    ///
    /// The record is kept as long as [`record_ttl`] says. The sender names
    /// the recipient and the caller, so two recipients sharing one store
    /// never refuse each other's requests, and a store that bounds each
    /// sender's share refuses one flooding caller alone.
    pub(super) async fn record(
        &self,
        audience: Option<&str>,
        caller: &CallerName,
        key: &[u8; 32],
        stamp: i64,
        now: i64,
        tolerance: Duration,
    ) -> Result<(), Rejection> {
        let audience = audience.unwrap_or_default();
        let sender = format!(
            "{NAMESPACE}:{}:{audience}:{}:",
            audience.len(),
            caller.name()
        );
        let jti = axess_rng::hex::encode(key);
        let ttl = record_ttl(stamp, now, tolerance);
        match self.0.record(&sender, &jti, ttl).await {
            Ok(()) => Ok(()),
            Err(JtiReplayError::AlreadyUsed(_)) => Err(Rejection::Replay(caller.clone())),
            Err(JtiReplayError::SenderFull) => Err(Rejection::CacheFull),
            Err(JtiReplayError::Backend(_)) => Err(Rejection::StoreUnavailable),
        }
    }
}

/// How long the record of a request stamped `stamp` is kept, counted from
/// when the clock read `now` (both in whole seconds), under the route's
/// `tolerance`.
///
/// A replica accepts the stamp while its clock reads, in whole seconds,
/// within the tolerance either side of it, so through the last instant
/// before `stamp + tolerance + 1`. The record is kept until then, and for
/// the tolerance again, so that a replica whose clock runs behind the one
/// that recorded it, by up to the tolerance, still finds it while it accepts
/// the stamp. The store counts the time from its own receipt of the record,
/// which is no earlier than `now`. At most three times the tolerance and one
/// second.
fn record_ttl(stamp: i64, now: i64, tolerance: Duration) -> Duration {
    let tolerance = tolerance.as_secs();
    let left = i128::from(stamp) + i128::from(tolerance) + 1 - i128::from(now);
    let left = u64::try_from(left.max(1)).unwrap_or(u64::MAX);
    Duration::from_secs(left.saturating_add(tolerance))
}
