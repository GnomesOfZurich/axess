//! [`DeviceKeyService`] with its store's type erased, so the session layer
//! holds one whatever device store a deployment uses.

use std::future::Future;
use std::pin::Pin;

use axess_clock::Timestamp;

use super::{DeviceKeyConfig, DeviceKeyError, DeviceKeyService, KeyChallenge, KeyProof, ProvedKey};
use super::{KeyThumbprint, ProvenKey, RegisteredKey, RequestProof, RequestProofSender};
use crate::authn::event::AuthEvent;
use crate::authn::ids::{DeviceId, TenantId, UserId};
use crate::device::store::DeviceStore;

/// A device store's error, kept as its text.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct StoreFault(String);

/// A refusal of the erased service.
pub(crate) type KeyRefusal = DeviceKeyError<StoreFault>;

type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, KeyRefusal>> + Send + 'a>>;

/// A key service as a session assembly holds its sessions to it.
#[derive(Clone)]
pub(crate) struct HeldKeys {
    pub(crate) service: std::sync::Arc<dyn ErasedDeviceKeys>,
    /// Whether the assembly mounts the two key routes. Only then does its
    /// layer mark a `POST` to either path, which CSRF lets through without
    /// a token: an assembly beside the one that mounts them answers neither.
    pub(crate) routes_mounted: bool,
}

/// A registration as the layer hands it over.
pub(crate) struct Registration<'a> {
    pub(crate) tenant: &'a TenantId,
    pub(crate) device: &'a DeviceId,
    pub(crate) owner: &'a UserId,
    pub(crate) proof: KeyProof<'a>,
    pub(crate) offer: &'a str,
    pub(crate) now: Timestamp,
}

pub(crate) trait ErasedDeviceKeys: Send + Sync + 'static {
    fn config(&self) -> &DeviceKeyConfig;
    fn metrics(&self) -> &dyn crate::metrics::DeviceKeyMetrics;
    fn register<'a>(&'a self, registration: Registration<'a>) -> Answer<'a, RegisteredKey>;
    fn prove<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        proof: KeyProof<'a>,
        now: Timestamp,
    ) -> Answer<'a, ProvedKey>;
    fn challenge<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        now: Timestamp,
    ) -> Answer<'a, (KeyThumbprint, KeyChallenge)>;
    fn emit<'a>(&'a self, event: AuthEvent) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
    /// Whether a session of `user` may be bound to `proven`
    /// ([`DeviceKeyService::claim_for_binding`]); a store that cannot answer
    /// binds nothing.
    fn claim_for_binding<'a>(
        &'a self,
        proven: &'a ProvenKey,
        user: &'a UserId,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>>;
    /// Whether the service takes proofs on ordinary requests.
    fn takes_request_proofs(&self) -> bool;
    /// The key a proof riding on an ordinary request proves for `device` of
    /// `tenant`, `None` when the service takes no such proofs or the proof
    /// does not stand, and [`ProofUnjudged`] when a store did not answer.
    fn request_proof<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        sender: RequestProofSender,
        proof: RequestProof<'a>,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ProvenKey>, ProofUnjudged>> + Send + 'a>>;
}

/// The device store or the replay store did not answer, so whether a request
/// proof stands is not known. The service has logged and counted it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProofUnjudged;

/// The refusal of an operation at the key paths. A device whose row does not
/// read is over for its browser, as a device that is gone: every retry would
/// meet the same row. The log names the row, for whoever mends the store.
fn erase<S: DeviceStore>(
    tenant: &TenantId,
    device: &DeviceId,
    refusal: DeviceKeyError<S::Error>,
) -> KeyRefusal {
    match refusal {
        DeviceKeyError::Store(e) if S::is_unreadable_row(&e) => {
            tracing::warn!(tenant_id = %tenant, device_id = %device, error = %e, "the row of a device at the key paths cannot be read");
            DeviceKeyError::Ended
        }
        DeviceKeyError::Proof(e) => DeviceKeyError::Proof(e),
        DeviceKeyError::Registered => DeviceKeyError::Registered,
        DeviceKeyError::NotOwner => DeviceKeyError::NotOwner,
        DeviceKeyError::Keyless => DeviceKeyError::Keyless,
        DeviceKeyError::Ended => DeviceKeyError::Ended,
        DeviceKeyError::Stale { current } => DeviceKeyError::Stale { current },
        DeviceKeyError::Contended => DeviceKeyError::Contended,
        DeviceKeyError::Replayed => DeviceKeyError::Replayed,
        DeviceKeyError::TooManyProofs => DeviceKeyError::TooManyProofs,
        DeviceKeyError::ReplayStore(m) => DeviceKeyError::ReplayStore(m),
        DeviceKeyError::RequestProofsOff => DeviceKeyError::RequestProofsOff,
        DeviceKeyError::Store(e) => DeviceKeyError::Store(StoreFault(e.to_string())),
    }
}

impl<S: DeviceStore> ErasedDeviceKeys for DeviceKeyService<S> {
    fn config(&self) -> &DeviceKeyConfig {
        DeviceKeyService::config(self)
    }

    fn metrics(&self) -> &dyn crate::metrics::DeviceKeyMetrics {
        DeviceKeyService::metrics(self)
    }

    fn register<'a>(&'a self, r: Registration<'a>) -> Answer<'a, RegisteredKey> {
        Box::pin(async move {
            self.register_device_key(r.tenant, r.device, r.owner, r.proof, r.offer, r.now)
                .await
                .map_err(|refusal| erase::<S>(r.tenant, r.device, refusal))
        })
    }

    fn prove<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        proof: KeyProof<'a>,
        now: Timestamp,
    ) -> Answer<'a, ProvedKey> {
        Box::pin(async move {
            self.prove_device_key(tenant, device, proof, now)
                .await
                .map_err(|refusal| erase::<S>(tenant, device, refusal))
        })
    }

    fn challenge<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        now: Timestamp,
    ) -> Answer<'a, (KeyThumbprint, KeyChallenge)> {
        Box::pin(async move {
            self.key_and_challenge(tenant, device, now)
                .await
                .map_err(|refusal| erase::<S>(tenant, device, refusal))
        })
    }

    fn emit<'a>(&'a self, event: AuthEvent) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(DeviceKeyService::emit(self, event))
    }

    fn claim_for_binding<'a>(
        &'a self,
        proven: &'a ProvenKey,
        user: &'a UserId,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            match DeviceKeyService::claim_for_binding(self, proven, user, now).await {
                Ok(owned) => owned,
                // A device that is gone binds nothing, and says so to no one.
                Err(DeviceKeyError::Ended) => false,
                Err(refusal @ DeviceKeyError::Store(_)) => {
                    tracing::error!(error = %refusal, "the device's owner could not be read; the session is not bound");
                    false
                }
                // Reading the row and claiming its owner refuse in none of
                // these ways; were one to come, nothing is bound.
                Err(
                    DeviceKeyError::Proof(_)
                    | DeviceKeyError::Registered
                    | DeviceKeyError::NotOwner
                    | DeviceKeyError::Keyless
                    | DeviceKeyError::Stale { .. }
                    | DeviceKeyError::Contended
                    | DeviceKeyError::Replayed
                    | DeviceKeyError::TooManyProofs
                    | DeviceKeyError::ReplayStore(_)
                    | DeviceKeyError::RequestProofsOff,
                ) => false,
            }
        })
    }

    fn takes_request_proofs(&self) -> bool {
        self.accepts_request_proofs()
    }

    fn request_proof<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        sender: RequestProofSender,
        proof: RequestProof<'a>,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ProvenKey>, ProofUnjudged>> + Send + 'a>> {
        Box::pin(async move {
            match self.prove_request(tenant, device, sender, proof, now).await {
                Ok(proven) => Ok(Some(proven)),
                Err(DeviceKeyError::RequestProofsOff) => Ok(None),
                // The row is lost, and says so at every request: its session is
                // refused, so that the person signs in again. The service has
                // logged and counted it.
                Err(DeviceKeyError::Store(error)) if S::is_unreadable_row(&error) => Ok(None),
                Err(DeviceKeyError::ReplayStore(_) | DeviceKeyError::Store(_)) => {
                    Err(ProofUnjudged)
                }
                // The proof proves nothing; the service has already counted
                // it.
                Err(
                    refusal @ (DeviceKeyError::Proof(_)
                    | DeviceKeyError::Registered
                    | DeviceKeyError::NotOwner
                    | DeviceKeyError::Keyless
                    | DeviceKeyError::Ended
                    | DeviceKeyError::Stale { .. }
                    | DeviceKeyError::Contended
                    | DeviceKeyError::Replayed
                    | DeviceKeyError::TooManyProofs),
                ) => {
                    tracing::debug!(error = %refusal, "a request proof did not stand");
                    Ok(None)
                }
            }
        })
    }
}
