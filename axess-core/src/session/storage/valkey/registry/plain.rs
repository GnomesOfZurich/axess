//! The plain forms of the registry's steps that must not fail on a server
//! that stopped running scripts after the registry was built: a
//! registration, which refuses a sign-in when it fails, and an ending by
//! key, which leaves a session signed in when it fails. Each is carried out
//! with single commands where they can carry it.

use super::super::internal::{
    ENDED_AT_MEMBER, Member, UserKeys, ValkeyStoreError, pending_place, registry_key_ttl_secs,
};
use super::{ValkeySessionRegistry, expired_max, expired_min};
use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use crate::session::store::{RegisterOutcome, SessionRegistry};
use fred::prelude::*;

impl ValkeySessionRegistry {
    /// What the registry holds on `member`, and when the sessions of its
    /// user were last ended, in one round trip and without writing anything.
    pub(super) async fn read_member(
        &self,
        keys: &UserKeys,
        member: &str,
    ) -> Result<(Member, Option<f64>), ValkeyStoreError> {
        let reads = self.client.pipeline();
        reads.zscore::<(), _, _>(&keys.registry, member).await?;
        reads
            .zscore::<(), _, _>(&keys.registered_at, member)
            .await?;
        reads
            .zscore::<(), _, _>(&keys.ended_at, ENDED_AT_MEMBER)
            .await?;
        let (seen, registered, ended) = reads.all().await?;
        Ok((Member { seen, registered }, ended))
    }

    /// The plain form of a registration: the time of the user's last ending
    /// is read, and a session admitted at or before it is refused; otherwise
    /// the member is written as the registration script writes it, in one
    /// pipeline. The read and the write are separate, so an ending can fall
    /// between them; the member then carries `now_ms`, which was read before
    /// that ending, and `is_valid` does not hold it valid.
    pub(super) async fn register_by_commands(
        &self,
        keys: &UserKeys,
        member: &str,
        (now_ms, cutoff): (i64, f64),
        admitted_ms: i64,
        pending: bool,
    ) -> Result<RegisterOutcome, ValkeyStoreError> {
        let (held, ended) = self.read_member(keys, member).await?;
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
        // The time of the registration, which use never moves: the eviction
        // order. Not that of the admission: of two logins that crossed, the
        // later registration must be listed after the earlier one. Negated
        // while the login is under way. `NX`: a session registered again
        // keeps its first, unless it was pending and stands with this.
        let (only, score) = if held.pending() && !pending {
            (SetOptions::XX, now_ms)
        } else if pending {
            (SetOptions::NX, pending_place(now_ms))
        } else {
            (SetOptions::NX, now_ms)
        };
        pipeline
            .zadd::<(), _, _>(
                &keys.registered_at,
                Some(only),
                None,
                false,
                false,
                (score as f64, member),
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
    /// [`current_key`](SessionRegistry::current_key) finds it, then one
    /// command takes the members under `session` and under the target out of
    /// the registry, which ends the session. Answers the target.
    ///
    /// What is left beside them decides nothing, so a command that fails from
    /// there on is logged at `warn` and the ending stands: the caller has the
    /// watchers to tell. The registration times go, and the record under
    /// `session`. The records that led to the target stay until the user's
    /// keys expire; their target is gone, so none is followed.
    pub(super) async fn end_by_commands(
        &self,
        keys: &UserKeys,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<Option<SessionKey>, ValkeyStoreError> {
        let target = self.current_key(user_id, session).await?;
        let member = session.to_string();
        let mut members = vec![member.clone()];
        members.extend(target.map(|target| target.to_string()));
        self.client
            .zrem::<(), _, _>(&keys.registry, members.clone())
            .await?;
        if let Err(error) = self.forget_ended(keys, &member, members).await {
            tracing::warn!(
                target: "axess::session::valkey",
                user_id = %user_id,
                %error,
                "a session was ended, and what the registry kept beside it stays until its keys expire"
            );
        }
        Ok(target)
    }

    /// Remove what is kept beside `members`, which have left the registry:
    /// their registration times, and the record under `member`.
    async fn forget_ended(
        &self,
        keys: &UserKeys,
        member: &str,
        members: Vec<String>,
    ) -> Result<(), ValkeyStoreError> {
        let rest = self.client.pipeline();
        rest.zrem::<(), _, _>(&keys.registered_at, members).await?;
        rest.hdel::<(), _, _>(&keys.forward, member).await?;
        rest.zrem::<(), _, _>(&keys.forward_order, member).await?;
        Ok(rest.all::<()>().await?)
    }
}
