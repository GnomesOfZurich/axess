//! How a session comes into the registry: entered, pending while its login is
//! under way, and standing once the session is stored.

use super::super::internal::{
    ENDED_AT_MEMBER, REGISTER_ENDED_SINCE, REGISTER_REGISTERED, REGISTER_SCRIPT, ValkeyStoreError,
    registry_cutoff_ms, registry_key_ttl_secs, registry_member_ttl_ms, script_unavailable,
    user_keys,
};
use super::ValkeySessionRegistry;
use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use crate::session::store::{Admission, RegisterOutcome, StandOutcome};
use fred::prelude::*;
use tracing::debug;

impl ValkeySessionRegistry {
    /// Enter a session in the registry, pending or not.
    ///
    /// One server-side script over the user's keys and the time of their
    /// last ending, which share a slot: the check of that time and the
    /// write are one step. On a server that refuses the script or a command in
    /// it since the registry was built, the registration takes a plain form of
    /// separate commands, with a `warn` line: an ending that falls between
    /// its check and its write leaves a member whose time is from before it,
    /// which `is_valid` holds not valid, so the session is refused all the
    /// same.
    pub(super) async fn enter(
        &self,
        user_id: &UserId,
        session: &SessionKey,
        admission: Admission,
        pending: bool,
    ) -> Result<RegisterOutcome, ValkeyStoreError> {
        let keys = user_keys(&self.prefix, user_id)?;
        // A member is the 64 characters of the session's key, never its id.
        let member = session.to_string();
        let ttl_secs = registry_key_ttl_secs(self.ttl);
        // The score and the cutoff are the server's clock unless one is
        // injected, so a `MockClock` gives deterministic ordering. The time
        // the session was admitted is that clock set back by the age the
        // caller measured on its own: the two clocks need not agree.
        let now_ms = self.now_ms(&keys).await?;
        let cutoff = registry_cutoff_ms(now_ms, registry_member_ttl_ms(self.ttl));
        let age_ms = i64::try_from(admission.age().as_millis()).unwrap_or(i64::MAX);
        let admitted_ms = now_ms.saturating_sub(age_ms);
        let scripted: Result<String, _> = self
            .client
            .eval(
                REGISTER_SCRIPT,
                keys.with_ended_at(),
                vec![
                    Value::from(member.as_str()),
                    Value::from(now_ms.to_string().as_str()),
                    Value::from(cutoff.to_string().as_str()),
                    Value::from(ttl_secs.to_string().as_str()),
                    Value::from(admitted_ms.to_string().as_str()),
                    Value::from(ENDED_AT_MEMBER),
                    Value::from(if pending { "1" } else { "0" }),
                ],
            )
            .await;
        let reply = match scripted {
            Ok(reply) => reply,
            Err(e) if script_unavailable(&e) => {
                tracing::warn!(
                    target: "axess::session::valkey",
                    user_id = %user_id,
                    error = %e,
                    "the server refuses scripts, so a session was registered by separate commands"
                );
                return self
                    .register_by_commands(&keys, &member, (now_ms, cutoff), admitted_ms, pending)
                    .await;
            }
            Err(e) => return Err(e.into()),
        };
        let outcome = match reply.as_str() {
            REGISTER_REGISTERED => RegisterOutcome::Registered,
            REGISTER_ENDED_SINCE => RegisterOutcome::EndedSince,
            _ => {
                return Err(ValkeyStoreError::Connection(fred::error::Error::new(
                    fred::error::ErrorKind::Protocol,
                    "the register script answered neither registered nor ended-since",
                )));
            }
        };
        debug!(
            user_id = %user_id,
            session_id = %session.prefix(),
            outcome = ?outcome,
            "session registration in valkey registry"
        );
        Ok(outcome)
    }

    /// Have a pending session stand, now that it is stored.
    ///
    /// A read, a write that touches only a member still there (`XX`), and a
    /// read of what it left, no script: an ending or a move that falls between
    /// them takes the member away, and the last read finds it gone.
    pub(super) async fn settle_pending(
        &self,
        user_id: &UserId,
        session: &SessionKey,
    ) -> Result<StandOutcome, ValkeyStoreError> {
        let keys = user_keys(&self.prefix, user_id)?;
        let member = session.to_string();
        let member_ttl_ms = registry_member_ttl_ms(self.ttl);
        let (mut held, mut ended) = self.read_member(&keys, &member).await?;
        let now_ms = self.now_ms(&keys).await?;
        if held.stands(ended, now_ms, member_ttl_ms) && held.pending() {
            self.client
                .zadd::<(), _, _>(
                    &keys.registered_at,
                    Some(SetOptions::XX),
                    None,
                    false,
                    false,
                    (now_ms as f64, member.as_str()),
                )
                .await?;
            (held, ended) = self.read_member(&keys, &member).await?;
        }
        let stands = held.stands(ended, now_ms, member_ttl_ms) && !held.pending();
        Ok(if stands {
            StandOutcome::Stands
        } else {
            StandOutcome::NotHeld
        })
    }
}
