//! Refreshing a session only with the device's key, when the device has one.

use super::rotation::{KeyGate, KeyRefusal, Refresh};
// Named by the doc links below.
#[cfg(doc)]
use super::types::RefreshError;
use crate::authn::ids::{DeviceId, TenantId};
use crate::device::DeviceStore;
use crate::device_key::{DeviceKeyError, DeviceKeyService, KeyProof, KeyThumbprint};
use axess_clock::Timestamp;
use std::future::Future;
use std::pin::Pin;

struct ProvedBy<'a, D: DeviceStore> {
    keys: &'a DeviceKeyService<D>,
    proof: Option<KeyProof<'a>>,
}

impl<D: DeviceStore> KeyGate for ProvedBy<'_, D> {
    fn prove<'a>(
        &'a self,
        tenant: &'a TenantId,
        device: &'a DeviceId,
        now: Timestamp,
    ) -> Pin<Box<dyn Future<Output = Result<Option<KeyThumbprint>, KeyRefusal>> + Send + 'a>> {
        Box::pin(async move {
            match self
                .keys
                .prove_key_of_secret_holder(tenant, device, self.proof, now)
                .await
            {
                Ok(proved) => Ok(Some(proved.thumbprint)),
                // A device without a key is held to none.
                Err(DeviceKeyError::Keyless) => Ok(None),
                Err(DeviceKeyError::Stale { current }) => {
                    Err(KeyRefusal::Required(current.to_text()))
                }
                Err(DeviceKeyError::Proof(_)) => Err(KeyRefusal::Invalid),
                Err(DeviceKeyError::Ended) => Err(KeyRefusal::Ended),
                Err(DeviceKeyError::Store(error)) => Err(KeyRefusal::Store(error.to_string())),
                // The row kept changing under the write: nothing was decided,
                // and the refresh is answered as one the store could not
                // serve, with nothing revoked.
                Err(contended @ DeviceKeyError::Contended) => {
                    Err(KeyRefusal::Store(contended.to_string()))
                }
                // Proving a held key refuses in none of these ways; were one
                // to come, it is answered as the store's, revoking nothing.
                Err(
                    other @ (DeviceKeyError::Registered
                    | DeviceKeyError::NotOwner
                    | DeviceKeyError::Replayed
                    | DeviceKeyError::TooManyProofs
                    | DeviceKeyError::ReplayStore(_)
                    | DeviceKeyError::RequestProofsOff),
                ) => Err(KeyRefusal::Store(other.to_string())),
            }
        })
    }
}

impl<'a, F, C> Refresh<'a, F, C> {
    /// Hold the refresh to the device's key: a token whose device has a key
    /// refreshes only with a proof by that key over the device's current
    /// challenge.
    ///
    /// - A proof that stands replaces the challenge, the token rotates as
    ///   usual, and the session the refresh builds is bound to the key.
    /// - A proof that is the key's and answers a stale challenge changes
    ///   nothing: [`RefreshError::KeyProofRequired`] carries the challenge
    ///   to sign.
    /// - No proof, one that is not the key's, or one in the browser shape
    ///   (made for the session layer's key paths, the one place a browser's
    ///   key signs) means the token is held without the key. The family is
    ///   revoked and the compromise hook runs, as for a rotated-out token
    ///   that comes back, and the answer is
    ///   [`RefreshError::KeyProofInvalid`].
    /// - A revoked or missing device is [`RefreshError::DeviceRevoked`], and
    ///   a device store that cannot answer is [`RefreshError::DeviceStore`].
    ///
    /// The device row decides, not the token: a token issued before its
    /// device took a key is held to the key from then on, and a token whose
    /// device has no key, or that names no device, refreshes as before.
    ///
    /// `proof` is what the client sent with the token, with the method and
    /// URL of the refresh request as the server knows them. The key check
    /// runs after every other check, since it is the one that consumes
    /// something.
    ///
    /// # Example
    ///
    #[cfg_attr(feature = "testing", doc = "```")]
    #[cfg_attr(not(feature = "testing"), doc = "```ignore")]
    /// use axess_core::device_key::{DeviceKeyConfig, DeviceKeyService, KeyProof, KeyProofShape};
    /// use axess_core::session::refresh::{Refresh, RefreshError};
    ///
    /// # use axess_core::device::{DeviceBinding, DeviceStore};
    /// # use axess_core::device_key::{KeyChallenge, KeyThumbprint};
    /// # use axess_core::session::refresh::{IssueRequest, RefreshTokenConfig, issue_refresh_token};
    /// # use axess_factors::key_proof::{ProofTarget, testing::SoftwareKey};
    /// # use axess_core::device::{DeviceLifecycleService, FingerprintHash, MemoryDeviceStore};
    /// # use axess_core::testing::{MemoryRefreshTokenStore, MockClock, MockRng};
    /// # #[tokio::main]
    /// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let tenant = axess_identity::testing::tenant("acme");
    /// # let user = axess_identity::testing::user("alice");
    /// # let now = MockClock::reference_time();
    /// # let clock = std::sync::Arc::new(MockClock::at(now));
    /// # let (config, rng) = (RefreshTokenConfig::default(), MockRng::new(1));
    /// # let devices = MemoryDeviceStore::new();
    /// # let tokens = MemoryRefreshTokenStore::new().with_clock(clock);
    /// # let fingerprint = FingerprintHash::from_bytes([1; 32]);
    /// # let new_id = || axess_identity::testing::device("phone");
    /// # let phone = DeviceLifecycleService::new(devices.clone())
    /// #     .ensure_device(&tenant, Some(&user), fingerprint, now, new_id)
    /// #     .await?;
    /// # // The phone holds a key, as its registration leaves it.
    /// # let key = SoftwareKey::from_seed([7; 32]);
    /// # let mut row = devices.load(&tenant, &phone).await?.ok_or("the phone")?;
    /// # row.bindings.push(DeviceBinding::Key {
    /// #     thumbprint: KeyThumbprint::from_bytes(key.public().thumbprint()),
    /// #     public_key: key.public().into(),
    /// #     shape: KeyProofShape::App,
    /// #     bound_at: now,
    /// #     proven_at: now,
    /// #     challenge: KeyChallenge::mint(&rng),
    /// #     challenge_issued_at: now,
    /// # });
    /// # devices.save(&row, now).await?;
    /// # let request = IssueRequest {
    /// #     user_id: &user, tenant_id: &tenant, device_info: None, device_id: Some(phone),
    /// #     tenant_provider: None,
    /// # };
    /// # let (token, _) = issue_refresh_token(request, &config, &tokens, &rng, now).await?;
    /// let keys = DeviceKeyService::new(devices, DeviceKeyConfig::new("https://app.example.com"))?;
    /// // This endpoint's own URL, as the server knows it.
    /// let url = "https://app.example.com/token";
    ///
    /// # let challenge = keys.current_key_challenge(&tenant, &phone, now).await?.to_text();
    /// # let shape = axess_factors::key_proof::KeyProofShape::App;
    /// # let jws = &key.sign(shape, ProofTarget { method: "POST", url }, &challenge, false);
    /// // `jws` is the app's signature over the device's current challenge.
    /// let proof = KeyProof { jws, shape: KeyProofShape::App, method: "POST", url };
    /// let (session, rotated) = Refresh::new(&token, &tenant, |_| async { true })
    ///     .device_store(keys.store())
    ///     .device_key(&keys, Some(proof))
    ///     .run(&tokens, &config, &rng, now)
    ///     .await?;
    /// assert_eq!(session.key_binding.map(|binding| binding.device_id), Some(phone));
    ///
    /// // The replacement token without the key: its family is revoked.
    /// let (token, _) = rotated.ok_or("rotation is on by default")?;
    /// let refused = Refresh::new(&token, &tenant, |_| async { true })
    ///     .device_store(keys.store())
    ///     .device_key(&keys, None)
    ///     .run(&tokens, &config, &rng, now)
    ///     .await;
    /// assert!(matches!(refused, Err(RefreshError::KeyProofInvalid)));
    /// # Ok(())
    /// # }
    /// ```
    pub fn device_key<D: DeviceStore>(
        self,
        keys: &'a DeviceKeyService<D>,
        proof: Option<KeyProof<'a>>,
    ) -> Self {
        self.key_gate(Box::new(ProvedBy { keys, proof }))
    }
}

#[cfg(test)]
mod tests;
