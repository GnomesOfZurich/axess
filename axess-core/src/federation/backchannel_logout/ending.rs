//! Ending the sessions a validated logout token names: the one its `sid`
//! maps to, or those of its `sub` that the issuer established.
//!
//! The sid store holds the key each login registered. A rotation since (a
//! step-up, `rotate_session`, `regenerate`) moved the session to a new key,
//! and the registry answers for the key it held before: it follows the
//! move both when asked which key the session is under now and when asked
//! to end it. A session the registry holds under no key has ended already,
//! so nothing is ended or reported for it: a logout reports only an ending
//! that happened.

use super::{BackChannelLogoutHandler, LogoutTokenClaims, SidKey, loggable};
use crate::authn::ids::UserId;
use crate::federation::sid_map::{SidLookup, SubjectSession};
use crate::session::id::SessionKey;

/// What the token's `sid` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SidOutcome {
    /// The token has no `sid`, or no session is on record for it: the `sub`
    /// decides.
    Unmapped,
    /// The `sid` maps to a session recorded for another tenant than the one
    /// whose provider verified the token, which is not the token's to end.
    /// Tenants that share an issuer share its sessions, so the verifying
    /// tenant may have a login of the `sid` as well, whose own mapping
    /// expired, was evicted or never was: the `sub` is asked for those
    /// ([`Named::BySid`]).
    OutOfScope,
    /// The session the `sid` maps to ended.
    Ended(SessionKey),
    /// The session the `sid` maps to had ended already. The token named that
    /// session: its `sub` is asked for other logins of the `sid` alone.
    Gone(SessionKey),
    /// The `sid` maps to a session the registry could not end or could not
    /// be asked about, or the store could not be read.
    Failed,
}

/// What asking the registry to end one session did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// The registry held the session and ended it.
    Ended,
    /// The registry holds no session under the key, nor under a key a move
    /// took it to: it has ended already, and nothing was asked to end.
    NotHeld,
    /// The registry could not be asked, or could not end the session.
    Failed,
}

/// Which sessions of the token's `sub` the token is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Named {
    /// Every one: the token has no `sid`, or none that is on record.
    All,
    /// Those whose login carried the token's `sid`, and those whose record
    /// does not say which one it carried.
    BySid,
    /// Those whose login carried the token's `sid`: older logins of the
    /// session the `sid` maps to, whose own mapping expired or was evicted
    /// before that one took the `sid`. That one, named here, keeps its
    /// records, which tell a token sent again that its session has ended.
    OthersOf(SessionKey),
}

impl Named {
    /// Whether a token with the `sid` `token` is about the session `held`.
    fn covers(self, token: Option<&str>, held: &SubjectSession) -> bool {
        match (self, held.sid.as_deref()) {
            (Self::All, _) | (Self::BySid, None) => true,
            (Self::BySid, Some(sid)) => Some(sid) == token,
            (Self::OthersOf(mapped), sid) => {
                sid.is_some() && sid == token && held.session != mapped
            }
        }
    }
}

/// What the token's `sub` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SubOutcome {
    /// The registry, or the store, failed for at least one session.
    pub(super) failed: bool,
    /// How many sessions of the subject the store listed for the verifying
    /// tenant that the registry still held (ended, or failed to end). A
    /// listed session that had ended already is not counted: a token that
    /// ended nothing is counted as unmatched.
    pub(super) found: usize,
}

impl BackChannelLogoutHandler {
    /// Note whom the token names, for a login that is not complete yet;
    /// whether the store took it.
    pub(super) async fn note(&self, claims: &LogoutTokenClaims) -> bool {
        let noted = self.sid_map.note_logout(
            &claims.iss,
            claims.sid.as_deref(),
            claims.sub.as_deref(),
            claims.tenant.as_ref(),
            self.clock.now(),
        );
        match noted.await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(
                    iss = %loggable(&claims.iss),
                    error = %e,
                    "back-channel logout: the logout was not noted for the logins under way; \
                     answering retryable"
                );
                false
            }
        }
    }

    /// End the session the token's `sid` maps to, if it maps to one.
    pub(super) async fn end_by_sid(&self, claims: &LogoutTokenClaims) -> SidOutcome {
        let Some(ref sid) = claims.sid else {
            return SidOutcome::Unmapped;
        };
        let key: SidKey = (claims.iss.clone(), sid.clone());
        // Only a mapping recorded for the tenant whose provider verified the
        // token is this token's to end.
        let found = match self.sid_map.look_up(&key, claims.tenant.as_ref()).await {
            Ok(found) => found,
            Err(e) => {
                tracing::warn!(
                    iss = %loggable(&claims.iss),
                    error = %e,
                    "back-channel logout: the sid store could not be read; answering retryable"
                );
                return SidOutcome::Failed;
            }
        };
        let (user_id, session_id, _) = match found {
            SidLookup::Mapped(entry) => entry,
            SidLookup::OutOfScope => {
                tracing::warn!(
                    iss = %loggable(&claims.iss),
                    "back-channel logout: the sid is on record for another tenant than the one \
                     whose provider verified the token; ending this tenant's logins of it alone"
                );
                return SidOutcome::OutOfScope;
            }
            SidLookup::Unmapped => {
                if claims.sub.is_none() {
                    tracing::warn!(
                        iss = %loggable(&claims.iss),
                        "back-channel logout: sid not found in sid map and no sub to fall back to"
                    );
                }
                return SidOutcome::Unmapped;
            }
        };
        tracing::info!(
            iss = %loggable(&claims.iss),
            user_id = %user_id,
            "back-channel logout: invalidating session by OIDC sid"
        );
        match self
            .invalidate(&claims.iss, "sid", &user_id, &session_id)
            .await
        {
            Ending::Ended => {}
            Ending::Failed => return SidOutcome::Failed,
            Ending::NotHeld => {
                // Gone already: nothing is reported.
                self.forget_subject(&claims.iss, &user_id, &session_id)
                    .await;
                return SidOutcome::Gone(session_id);
            }
        }
        self.forget_subject(&claims.iss, &user_id, &session_id)
            .await;
        self.report_ended(&claims.iss, &user_id, &session_id).await;
        SidOutcome::Ended(session_id)
    }

    /// Drop an ended session from its subject's record. Its `sid` mapping
    /// stays until it ages out or a login takes the `sid` over: the
    /// provider sends a token to each of its clients, and again to one that
    /// did not answer, and a `sid` that maps to nothing falls back to the
    /// subject and would end that person's other sessions.
    async fn forget_subject(&self, iss: &str, user_id: &UserId, session_id: &SessionKey) {
        if let Err(e) = self
            .sid_map
            .forget_subject_session(iss, user_id, session_id)
            .await
        {
            tracing::warn!(
                error = %e,
                "back-channel logout: the ended session stays on its subject's record"
            );
        }
    }

    /// End the sessions of the token's `sub` that its issuer established and
    /// that the token is about by `named`.
    pub(super) async fn end_by_sub(&self, claims: &LogoutTokenClaims, named: Named) -> SubOutcome {
        let Some(ref sub) = claims.sub else {
            return SubOutcome {
                failed: false,
                found: 0,
            };
        };
        let mut owned = match self
            .sid_map
            .subject_sessions(&claims.iss, sub, claims.tenant.as_ref())
            .await
        {
            Ok(owned) => owned,
            Err(e) => {
                tracing::warn!(
                    iss = %loggable(&claims.iss),
                    error = %e,
                    "back-channel logout: the sid store could not be read; answering retryable"
                );
                return SubOutcome {
                    failed: true,
                    found: 0,
                };
            }
        };
        owned.retain(|held| named.covers(claims.sid.as_deref(), held));
        if owned.is_empty() && !matches!(named, Named::OthersOf(_)) {
            tracing::warn!(
                iss = %loggable(&claims.iss),
                "back-channel logout: no session of this subject that the token is about \
                 was established through this issuer; ignoring sub"
            );
        }
        let (mut found, mut failed) = (0, false);
        for held in owned {
            let (user_id, session_id) = (held.user, held.session);
            let ending = self
                .invalidate(&claims.iss, "sub", &user_id, &session_id)
                .await;
            if ending == Ending::Failed {
                found += 1;
                failed = true;
                continue;
            }
            // Ended, or gone already: either way its `sid` stays on record as
            // that of a session that ended.
            self.forget_subject(&claims.iss, &user_id, &session_id)
                .await;
            if ending == Ending::Ended {
                found += 1;
                self.report_ended(&claims.iss, &user_id, &session_id).await;
            }
        }
        SubOutcome { failed, found }
    }

    /// End one session in the registry, named by the key the sid store
    /// holds: first ask whether the registry holds the session under that
    /// key or a key a move took it to, then end it by the same key (the
    /// ending follows any move, one that lands after the question too).
    /// When the registry fails, leave the mappings for the IdP's retry and
    /// log it.
    async fn invalidate(
        &self,
        iss: &str,
        by: &'static str,
        user_id: &UserId,
        session_id: &SessionKey,
    ) -> Ending {
        let ended = match self.registry.current_key(user_id, session_id).await {
            Ok(None) => {
                tracing::debug!(
                    iss = %loggable(iss),
                    by,
                    "back-channel logout: the registry no longer holds the session; nothing to end"
                );
                return Ending::NotHeld;
            }
            Ok(Some(_)) => self.registry.invalidate_session(user_id, session_id).await,
            Err(e) => Err(e),
        };
        match ended {
            Ok(_) => Ending::Ended,
            Err(e) => {
                tracing::warn!(
                    iss = %loggable(iss),
                    by,
                    error = %e,
                    "back-channel logout: the registry did not end a session; answering retryable"
                );
                Ending::Failed
            }
        }
    }
}
