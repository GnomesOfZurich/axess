//! The plain forms of the registry's steps that must not fail on a server
//! that stopped running scripts after the registry was built: a
//! registration, which refuses a sign-in when it fails, and an ending by
//! key, which leaves a session signed in when it fails. Each is carried out
//! with single commands where they can carry it.

use super::super::internal::{ENDED_AT_MEMBER, UserKeys, ValkeyStoreError, registry_key_ttl_secs};
use super::{ValkeySessionRegistry, expired_max, expired_min};
use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use crate::session::store::{RegisterOutcome, SessionRegistry};
use fred::prelude::*;

impl ValkeySessionRegistry {
    /// The plain form of a registration: the time of the user's last ending
    /// is read, and a session admitted at or before it is refused; otherwise
    /// the member is written as the registration script writes it, in one
    /// pipeline. The read and the write are separate, so an ending can fall
    /// between them; the member then carries an admission time at or before
    /// that ending, and `is_valid` does not hold it valid.
    pub(super) async fn register_by_commands(
        &self,
        keys: &UserKeys,
        member: &str,
        (now_ms, cutoff): (i64, f64),
        admitted_ms: i64,
    ) -> Result<RegisterOutcome, ValkeyStoreError> {
        let ended: Option<f64> = self.client.zscore(&keys.ended_at, ENDED_AT_MEMBER).await?;
        if ended.is_some_and(|ended| admitted_ms as f64 <= ended) {
            return Ok(RegisterOutcome::EndedSince);
        }
        let ttl_secs = registry_key_ttl_secs(self.ttl);
        let pipeline = self.client.pipeline();
        pipeline
            .zremrangebyscore::<(), _, _, _>(&keys.registry, expired_min(), expired_max(cutoff))
            .await?;
        pipeline
            .zadd::<(), _, _>(
                &keys.registry,
                None,
                None,
                false,
                false,
                (now_ms as f64, member),
            )
            .await?;
        // The time the session was admitted, which use never moves: the
        // eviction order. `NX`: a session registered again keeps its first.
        pipeline
            .zadd::<(), _, _>(
                &keys.registered_at,
                Some(SetOptions::NX),
                None,
                false,
                false,
                (admitted_ms as f64, member),
            )
            .await?;
        // A registered key is not a former one: a record kept under it goes.
        pipeline.hdel::<(), _, _>(&keys.forward, member).await?;
        pipeline
            .zrem::<(), _, _>(&keys.forward_order, member)
            .await?;
        for key in keys.all() {
            pipeline.expire::<(), _>(key, ttl_secs, None).await?;
        }
        pipeline.all::<()>().await?;
        Ok(RegisterOutcome::Registered)
    }

    /// The plain form of an ending by key. A revocation that fails leaves a
    /// session signed in, so it is carried out with single commands where
    /// they can carry it: the target is found as
    /// [`current_key`](SessionRegistry::current_key) finds it, then the
    /// member, the registration time and the record under `session` go, and
    /// the target's member and registration time. The records that led to
    /// the target stay until the user's keys expire; their target is gone,
    /// so none is followed. Answers the target.
    pub(super) async fn end_by_commands(
        &self,
        keys: &UserKeys,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, ValkeyStoreError> {
        let target = self.current_key(user_id, session).await?;
        let member = session.to_string();
        self.client
            .zrem::<(), _, _>(&keys.registry, &member)
            .await?;
        self.client
            .zrem::<(), _, _>(&keys.registered_at, &member)
            .await?;
        self.client.hdel::<(), _, _>(&keys.forward, &member).await?;
        self.client
            .zrem::<(), _, _>(&keys.forward_order, &member)
            .await?;
        if let Some(target) = target.filter(|target| target != session) {
            let target = target.to_string();
            self.client
                .zrem::<(), _, _>(&keys.registry, &target)
                .await?;
            self.client
                .zrem::<(), _, _>(&keys.registered_at, &target)
                .await?;
        }
        Ok(target)
    }
}
