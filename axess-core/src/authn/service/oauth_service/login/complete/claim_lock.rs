//! What the callback of a login left in the session for its completion, as
//! one value: the lock that proves the claims are the callback's own, whom
//! the login was begun for, and when and from whom the callback came.

use axess_clock::Timestamp;
use axess_factors::oauth::{OAuthClaims, keys};
use subtle::ConstantTimeEq;

use super::super::helpers::compute_claim_lock;
use super::super::state::{CeremonyTenant, UnreadableBinding, binding_value, read_binding};
use crate::authn::error::AuthnError;
use crate::authn::factor::FederatedProvider;
use crate::authn::service::AuthnService;
use crate::authn::store::{FactorStore, IdentityStore};
use crate::session::extractor::AuthSession;

/// A login whose callback is finished and that is not complete yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct Finished {
    /// When the callback that brought the claims arrived.
    pub(in super::super) at: Timestamp,
    /// The issuer the provider that handled the callback is configured
    /// with, if it has one.
    pub(in super::super) issuer: Option<String>,
    /// The tenant the login was begun for, if it was for one.
    pub(in super::super) binding: Option<CeremonyTenant>,
    /// The kind of the provider, as the callback read it with the provider.
    pub(in super::super) kind: FederatedProvider,
}

/// The stored value does not read.
#[derive(Debug, PartialEq, Eq)]
struct Unreadable;

impl From<UnreadableBinding> for Unreadable {
    fn from(_: UnreadableBinding) -> Self {
        Self
    }
}

impl Finished {
    /// The session-bag form, with the claim `lock`: `{"lock": <text>,
    /// "at": <RFC 3339>, "issuer": <text or null>, "tenant": <id or null>,
    /// "provider_from_tenant": bool, "kind": <the kind>}`.
    ///
    /// One value under one key. Requests that share a session merge their
    /// writes key by key and any write may clear the bag for its size, so a
    /// tenant or a time under a key of its own could be gone while the lock
    /// was still there.
    pub(in super::super) fn to_value(&self, lock: &str) -> serde_json::Value {
        let mut value = binding_value(self.binding);
        value["lock"] = lock.into();
        value["at"] = self.at.to_rfc3339_numeric_offset().into();
        value["issuer"] = self.issuer.clone().into();
        value["kind"] = serde_json::json!(self.kind);
        value
    }

    /// Read the session-bag form: the lock, and the rest. A member left out
    /// makes it unreadable, as does the bare lock of an earlier release: what
    /// a value does not say is never taken for "none".
    fn from_value(value: &serde_json::Value) -> Result<(&str, Self), Unreadable> {
        let member = |key: &str| value.get(key).ok_or(Unreadable);
        let text = |key: &str| member(key)?.as_str().ok_or(Unreadable);
        let issuer = match member("issuer")? {
            serde_json::Value::Null => None,
            issuer => Some(issuer.as_str().ok_or(Unreadable)?.to_owned()),
        };
        let kind = serde_json::from_value(member("kind")?.clone()).map_err(|_| Unreadable)?;
        let finished = Self {
            at: Timestamp::parse_rfc3339(text("at")?).map_err(|_| Unreadable)?,
            issuer,
            binding: read_binding(value)?,
            kind,
        };
        Ok((text("lock")?, finished))
    }
}

impl<I, F> AuthnService<I, F>
where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    /// Take what the callback of this login left, and verify its lock.
    ///
    /// Atomically takes the stashed value from the session
    /// (single-use semantics: a replay of `complete_oauth_login` with
    /// the same session can't satisfy the check twice) and constant-
    /// time compares its lock against the one recomputed from the claims and
    /// current session id. A caller that bypassed `finish_oauth_login`
    /// (calling `complete` directly with attacker-supplied `User` /
    /// `OAuthClaims`) cannot satisfy this check because the session
    /// won't carry a matching lock.
    pub(super) async fn take_finished_login(
        &self,
        user: &crate::authn::types::User,
        claims: &OAuthClaims,
        session: &AuthSession,
    ) -> Result<Finished, AuthnError<I::Error>> {
        let left = session
            .take_custom(keys::CLAIM_LOCK)
            .await
            .unwrap_or_default();
        let expected = compute_claim_lock(claims.provider.as_ref(), &claims.subject, session).await;
        match Finished::from_value(&left) {
            Ok((lock, finished)) if lock.as_bytes().ct_eq(expected.as_bytes()).into() => {
                Ok(finished)
            }
            _ => {
                tracing::warn!(
                    user_id = %user.id,
                    provider = %super::super::super::logged_provider_name(&claims.provider),
                    "complete_oauth_login claim_lock missing, unreadable or mismatched; \
                     refusing (caller likely bypassed finish_oauth_login)"
                );
                Err(AuthnError::NoFlow)
            }
        }
    }
}

/// Leave `finished` in `session` as `finish_oauth_login` leaves it for a
/// login of `subject` through `provider`.
#[cfg(any(test, feature = "testing"))]
pub(super) async fn leave(
    session: &AuthSession,
    provider: &str,
    subject: &str,
    finished: &Finished,
) {
    let lock = compute_claim_lock(provider, subject, session).await;
    let stored = session
        .set_custom(keys::CLAIM_LOCK, finished.to_value(&lock))
        .await;
    assert!(stored, "the session holds it");
}

/// [`leave`] a login that finished now, on the clock of `svc`.
#[cfg(test)]
pub(super) async fn leave_finished<I, F>(
    svc: &AuthnService<I, F>,
    session: &AuthSession,
    provider: &str,
    subject: &str,
    issuer: Option<&str>,
    binding: Option<CeremonyTenant>,
) where
    I: IdentityStore,
    F: FactorStore<Error = I::Error>,
{
    let finished = Finished {
        at: svc.inner.clock.now(),
        issuer: issuer.map(str::to_owned),
        binding,
        kind: FederatedProvider::Custom(provider.to_owned()),
    };
    leave(session, provider, subject, &finished).await;
}

/// [`leave`] the login a test of an application describes.
#[cfg(any(test, feature = "testing"))]
pub(crate) async fn leave_finished_for(
    session: &AuthSession,
    login: crate::testing::oauth_provider::FinishedLogin<'_>,
) {
    use crate::testing::oauth_provider::BegunFor;

    let bound = |tenant, provider_from_tenant| CeremonyTenant {
        tenant,
        provider_from_tenant,
    };
    let finished = Finished {
        at: login.at,
        issuer: login.issuer.map(str::to_owned),
        binding: match login.begun_for {
            BegunFor::NoTenant => None,
            BegunFor::Tenant(tenant) => Some(bound(tenant, false)),
            BegunFor::TenantProvider(tenant) => Some(bound(tenant, true)),
        },
        kind: login.kind,
    };
    let claims = login.claims;
    leave(session, &claims.provider, &claims.subject, &finished).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finished(binding: Option<CeremonyTenant>) -> Finished {
        Finished {
            at: axess_clock::testing::MockClock::reference_time(),
            issuer: None,
            binding,
            kind: FederatedProvider::Custom("idp".into()),
        }
    }

    #[test]
    fn what_a_callback_leaves_reads_back() {
        let tenant = crate::authn::ids::testing::tenant("t1");
        for binding in [
            None,
            Some(CeremonyTenant {
                tenant,
                provider_from_tenant: false,
            }),
            Some(CeremonyTenant {
                tenant,
                provider_from_tenant: true,
            }),
        ] {
            let finished = finished(binding);
            let value = finished.to_value("lock");
            assert_eq!(Finished::from_value(&value), Ok(("lock", finished)));
        }
    }

    /// Nothing the value leaves out is taken for "none".
    #[test]
    fn a_value_that_leaves_a_member_out_does_not_read() {
        let whole = finished(None).to_value("lock");
        let members: Vec<String> = whole.as_object().unwrap().keys().cloned().collect();
        assert_eq!(members.len(), 6);
        for member in members {
            let mut value = whole.clone();
            value.as_object_mut().unwrap().remove(&member);
            assert_eq!(Finished::from_value(&value), Err(Unreadable), "{member}");
        }
        let bare = serde_json::json!("lock");
        assert_eq!(Finished::from_value(&bare), Err(Unreadable));
    }

    /// A provider from a tenant's configuration has a tenant.
    #[test]
    fn a_tenants_provider_without_a_tenant_does_not_read() {
        let mut value = finished(None).to_value("lock");
        value["provider_from_tenant"] = true.into();
        assert_eq!(Finished::from_value(&value), Err(Unreadable));
    }
}
