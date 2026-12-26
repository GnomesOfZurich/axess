//! Claiming the stored row for the login a request finishes
//! ([`LoginClaim`]).

use axess_clock::Timestamp;

use super::{ConsumeTarget, SessionInner};
use crate::session::data::{LOGIN_FLOW_KEY, LoginClaim, SessionData, merge_rotating_within};
use crate::session::store::ConditionalUpdate;

/// How many times the claim is written when other requests keep changing the
/// row.
const CLAIM_ATTEMPTS: usize = 4;

/// What became of a request's claim on the login it finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Claimed {
    /// This request finishes the login, and no other does.
    Held,
    /// The session is not this request's to sign in on.
    Refused,
    /// The session store did not answer. Whether the claim was written is not
    /// known; it lapses by itself.
    Unanswered,
}

impl SessionInner {
    /// Claim the stored row for the login this request finishes: of any number
    /// of requests that carry the session, one is answered [`Claimed::Held`]
    /// while the claim's lease lasts. The others may not register the session,
    /// move its entry or make room for it, and leave the session alone.
    ///
    /// Refused as well when the login's stamp on the row is another than the
    /// one this request loaded, and when the session is gone or being ended, by
    /// another request or by the finish of this one (`owed_ending`). A
    /// claim that a client of the store wrote twice, having lost the first
    /// answer, is known as this request's. A session with no stored row is
    /// this request's alone.
    pub(crate) async fn claim_login(&mut self, now: Timestamp) -> Claimed {
        if self.owed_ending.is_some() {
            return Claimed::Refused;
        }
        // The claim names the key this request minted, which no other has.
        if self.pre_cycle.is_none() {
            self.rotate_id();
        }
        let Some(ConsumeTarget {
            store,
            ttl,
            loaded: Some(base),
        }) = self.consume.clone()
        else {
            return Claimed::Held;
        };
        let row = self.pre_cycle.unwrap_or(*self.session.key());
        let claim = LoginClaim::new(now, *self.session.key());
        let mut seen = (*base).clone();
        for attempt in 1..=CLAIM_ATTEMPTS {
            if attempt > 1 {
                seen = match store.load_row(&row).await {
                    Ok(Some(row)) => row,
                    Ok(None) => return Claimed::Refused,
                    Err(e) => {
                        tracing::warn!(error = %e, "reading a session to finish its login failed");
                        return Claimed::Unanswered;
                    }
                };
            }
            if LoginClaim::on(&seen) == Some(claim) {
                self.claimed(&base, seen, claim);
                return Claimed::Held;
            }
            if !self.may_claim(&base, &seen, now) {
                return Claimed::Refused;
            }
            let mut claimed = seen.clone();
            claimed.revision = seen.revision.wrapping_add(1);
            claim.put_on(&mut claimed);
            match store.swap_row(&row, seen.revision, &claimed, ttl).await {
                Ok(ConditionalUpdate::Written) => {
                    self.claimed(&base, claimed, claim);
                    return Claimed::Held;
                }
                Ok(ConditionalUpdate::Gone) => return Claimed::Refused,
                Ok(ConditionalUpdate::Conflict) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "claiming a session to finish its login failed");
                    return Claimed::Unanswered;
                }
            }
        }
        Claimed::Refused
    }

    /// The row stands as `row`, with this request's claim on it. What another
    /// request took from it meanwhile stays taken; what it added stays on the
    /// row, which the login retires.
    fn claimed(&mut self, base: &SessionData, row: SessionData, claim: LoginClaim) {
        let merged = merge_rotating_within(base, &self.data, &row, self.custom_limits);
        self.custom_lost |= merged.custom_lost;
        self.data = merged.data.into();
        if let Some(target) = self.consume.as_mut() {
            target.loaded = Some(row.into());
        }
        self.login_claim = Some(claim);
    }

    /// Whether the row as `seen` is still this request's to claim, which it
    /// loaded as `base`.
    fn may_claim(&self, base: &SessionData, seen: &SessionData, now: Timestamp) -> bool {
        seen.ending.is_none()
            && self.claim_of_another(seen, now).is_none()
            && seen.custom.get(LOGIN_FLOW_KEY) == base.custom.get(LOGIN_FLOW_KEY)
    }

    /// The claim another request has on `row`, whose login it finishes. Once
    /// this request had claimed the row itself, any other claim is one that
    /// took it over.
    pub(crate) fn claim_of_another(&self, row: &SessionData, now: Timestamp) -> Option<LoginClaim> {
        let found = LoginClaim::on(row)?;
        match self.login_claim {
            Some(mine) => (found != mine).then_some(found),
            None => found.holds_at(now).then_some(found),
        }
    }
}
