#![cfg(all(feature = "testing", feature = "memory"))]
//! A password reset whose store fails to answer the write of the new password,
//! never answers at all, or answers once the caller has gone. It may be in
//! force all the same, so what was signed in with the old one goes, and the
//! caller gets an answer.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axess_clock::testing::Shift;
use axess_clock::{SignedDuration, Until};
use axess_core::Admission;
use axess_core::authn::event::{AuthEventStatus, AuthEventType};
use axess_core::authn::factor::{FactorConfig, FactorKind};
use axess_core::authn::ids::{DeviceId, TenantId, UserId};
use axess_core::authn::service::{AuthnService, AuthnServiceBuilder, RequestAuthnService};
use axess_core::authn::store::{AuthMethod, FactorStore, Fido2CredentialClaim, ResolvedFactor};
use axess_core::authn::types::AuthnScope;
use axess_core::authn::{AuditContext, AuthnError, RequestAudit};
use axess_core::session::refresh::{
    DeviceTokenRevocation, RefreshToken, RefreshTokenId, RefreshTokenStore, RotationOutcome,
    TokenFamilyId,
};
use axess_core::session::store::{MemorySessionRegistry, SessionRegistry};
use axess_core::session::{SessionId, SessionKey};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore, MockStoreError};
use axess_core::testing::{
    AuthSessionTestExt, MemoryRefreshTokenStore, MockClock, MockRng, test_session,
};
use common::{password_config, test_clock, test_tenant, test_user, uid, user_scope};

type Reset = Result<bool, AuthnError<MockStoreError>>;

/// Reset the password of a user who is signed in once, over `factors`, on a
/// service `configure` finishes: how the reset was answered within an hour, if
/// it was, and how many sessions the user has then.
async fn reset_over<F>(
    clock: &MockClock,
    factors: F,
    configure: impl FnOnce(
        AuthnServiceBuilder<MockIdentityStore, F>,
    ) -> AuthnServiceBuilder<MockIdentityStore, F>,
) -> (Option<Reset>, usize)
where
    F: FactorStore<Error = MockStoreError> + 'static,
{
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let builder = AuthnService::builder(identity, factors)
        .with_clock(clock.clone())
        .with_registry(registry.clone());
    let service = configure(builder)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    session
        .set_authenticated(uid("u1"), test_tenant().id, common::start())
        .await;
    let key = session.registered_key().await;
    registry
        .register(&uid("u1"), &key, Admission::immediate())
        .await
        .expect("registered");
    let token = service
        .begin_password_reset("alice", "default", Duration::from_secs(300))
        .await
        .expect("begun")
        .expect("a token");

    let alice = uid("u1");
    let reset = service.complete_password_reset(&alice, &token, "A-Fresh-Passw0rd!x");
    let reset = tokio::time::timeout(Duration::from_secs(3600), reset).await;
    let held = registry.active_sessions(&alice).await;
    (reset.ok(), held.expect("the sessions").len())
}

fn factors() -> MockFactorStore {
    MockFactorStore::new().with_factor(user_scope(), password_config("Sample2+"))
}

#[tokio::test]
async fn a_reset_whose_write_is_not_answered_ends_the_sessions() {
    let clock = test_clock();
    let factors = factors();
    factors.arm_save_factor_failure();
    let (reset, held) = reset_over(&clock, factors, |builder| builder).await;
    assert!(
        matches!(reset, Some(Err(AuthnError::Store(_)))),
        "{reset:?}"
    );
    assert_eq!(held, 0, "still signed in");
}

/// The store has the new password and never says so.
#[tokio::test(start_paused = true)]
async fn a_reset_whose_store_never_answers_ends_the_sessions() {
    let clock = test_clock();
    let (reset, held) = reset_over(&clock, Silent(factors()), |builder| builder).await;
    assert_eq!(held, 0, "an hour later still signed in by the old password");
    assert!(
        matches!(reset, Some(Err(AuthnError::ExternalService(_)))),
        "{reset:?}"
    );
}

/// The refresh tokens are revoked before the sessions end. A store of them that
/// never answers does not keep the sessions.
#[tokio::test(start_paused = true)]
async fn a_reset_whose_refresh_tokens_are_never_revoked_ends_the_sessions() {
    let clock = test_clock();
    let tokens = SilentTokens(MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone())));
    let (reset, held) = reset_over(&clock, factors(), |builder| {
        builder.with_refresh_store(tokens)
    })
    .await;
    assert_eq!(held, 0, "an hour later still signed in by the old password");
    assert!(
        matches!(reset, Some(Err(AuthnError::ExternalService(_)))),
        "{reset:?}"
    );
}

/// A factor store that never answers the write of a factor.
struct Silent(MockFactorStore);

impl FactorStore for Silent {
    type Error = MockStoreError;
    async fn resolve_factor(
        &self,
        scope: &AuthnScope,
        kind: FactorKind,
    ) -> Result<Option<ResolvedFactor>, Self::Error> {
        self.0.resolve_factor(scope, kind).await
    }
    async fn load_factor(
        &self,
        scope: &AuthnScope,
        kind: FactorKind,
    ) -> Result<Option<FactorConfig>, Self::Error> {
        self.0.load_factor(scope, kind).await
    }
    async fn save_factor(&self, scope: &AuthnScope, c: FactorConfig) -> Result<(), Self::Error> {
        self.0.save_factor(scope, c).await?;
        std::future::pending().await
    }
    async fn compare_and_save_factor(
        &self,
        scope: &AuthnScope,
        prior: &FactorConfig,
        updated: FactorConfig,
    ) -> Result<bool, Self::Error> {
        self.0.compare_and_save_factor(scope, prior, updated).await
    }
    async fn insert_factor_if_absent(
        &self,
        scope: &AuthnScope,
        config: FactorConfig,
    ) -> Result<bool, Self::Error> {
        self.0.insert_factor_if_absent(scope, config).await
    }
    async fn available_methods(
        &self,
        u: &UserId,
        t: &TenantId,
    ) -> Result<Vec<AuthMethod>, Self::Error> {
        self.0.available_methods(u, t).await
    }
    async fn save_method(&self, s: &AuthnScope, m: AuthMethod) -> Result<(), Self::Error> {
        self.0.save_method(s, m).await
    }
    async fn remove_method(&self, s: &AuthnScope, n: &str) -> Result<(), Self::Error> {
        self.0.remove_method(s, n).await
    }
    async fn set_method_enabled(
        &self,
        s: &AuthnScope,
        n: &str,
        e: bool,
    ) -> Result<bool, Self::Error> {
        self.0.set_method_enabled(s, n, e).await
    }
    async fn claim_fido2_credential(
        &self,
        t: &TenantId,
        u: &UserId,
        id: &[u8],
    ) -> Result<Fido2CredentialClaim, Self::Error> {
        self.0.claim_fido2_credential(t, u, id).await
    }
    async fn release_fido2_credential(
        &self,
        t: &TenantId,
        u: &UserId,
        id: &[u8],
    ) -> Result<(), Self::Error> {
        self.0.release_fido2_credential(t, u, id).await
    }
}

/// A refresh token store that never answers the revocation of a user's tokens.
#[derive(Clone)]
struct SilentTokens(MemoryRefreshTokenStore);

impl RefreshTokenStore for SilentTokens {
    type Error = Infallible;

    async fn store_token(&self, token: &RefreshToken) -> Result<(), Self::Error> {
        let Ok(()) = self.0.store_token(token).await;
        Ok(())
    }

    async fn find_token(&self, hash: &str) -> Result<Option<RefreshToken>, Self::Error> {
        let Ok(found) = self.0.find_token(hash).await;
        Ok(found)
    }

    async fn revoke_token(&self, id: &RefreshTokenId) -> Result<(), Self::Error> {
        let Ok(()) = self.0.revoke_token(id).await;
        Ok(())
    }

    async fn revoke_user_tokens(&self, user: &UserId) -> Result<(), Self::Error> {
        let Ok(()) = self.0.revoke_user_tokens(user).await;
        std::future::pending().await
    }

    async fn revoke_device_tokens(
        &self,
        tenant: &TenantId,
        device: &DeviceId,
    ) -> Result<DeviceTokenRevocation, Self::Error> {
        let Ok(revoked) = self.0.revoke_device_tokens(tenant, device).await;
        Ok(revoked)
    }

    async fn active_tokens(&self, user: &UserId) -> Result<Vec<RefreshToken>, Self::Error> {
        let Ok(active) = self.0.active_tokens(user).await;
        Ok(active)
    }

    async fn revoke_family(
        &self,
        user: &UserId,
        family: &TokenFamilyId,
    ) -> Result<(), Self::Error> {
        let Ok(()) = self.0.revoke_family(user, family).await;
        Ok(())
    }

    async fn issue_capped(&self, token: &RefreshToken, max: usize) -> Result<(), Self::Error> {
        let Ok(()) = self.0.issue_capped(token, max).await;
        Ok(())
    }

    async fn rotate_token(
        &self,
        parent: &RefreshTokenId,
        token: &RefreshToken,
    ) -> Result<RotationOutcome, Self::Error> {
        let Ok(outcome) = self.0.rotate_token(parent, token).await;
        Ok(outcome)
    }
}

/// Alice, who asked for a reset, over a factor store that takes `delay` to save
/// a password.
struct Slow {
    clock: MockClock,
    service: RequestAuthnService<MockIdentityStore, MockFactorStore>,
    identity: MockIdentityStore,
    factors: MockFactorStore,
    registry: MemorySessionRegistry,
    tokens: MemoryRefreshTokenStore,
    link: String,
}

impl Slow {
    async fn by(delay: Duration) -> Self {
        let clock = test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let tokens = MemoryRefreshTokenStore::new().with_clock(Arc::new(clock.clone()));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice"));
        let factors = factors();
        factors.arm_save_factor_delay(delay);
        let service = AuthnService::builder(identity.clone(), factors.clone())
            .with_clock(clock.clone())
            .with_registry(registry.clone())
            .with_refresh_store(tokens.clone())
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let asked = service.begin_password_reset("alice", "default", Duration::from_secs(300));
        let link = asked.await.expect("begun").expect("a token");
        Self {
            clock,
            service,
            identity,
            factors,
            registry,
            tokens,
            link,
        }
    }

    async fn reset(&self) -> Reset {
        let alice = uid("u1");
        let reset = self
            .service
            .complete_password_reset(&alice, &self.link, "A-Fresh-Passw0rd!x");
        reset.await
    }

    /// Alice signs in a second later, on an entry of its own and with a refresh
    /// token.
    async fn sign_in(&self, seed: u64) {
        self.clock.advance_secs(1);
        let (alice, rng) = (uid("u1"), MockRng::new(seed));
        let key = SessionKey::of(&SessionId::new(&rng));
        let entered = self.registry.register(&alice, &key, Admission::immediate());
        entered.await.expect("registered");
        let now = common::start();
        let Ok(()) = self
            .tokens
            .store_token(&RefreshToken {
                id: RefreshTokenId::new(&rng),
                user_id: alice,
                tenant_id: test_tenant().id,
                token_hash: format!("hash-{seed}"),
                issued_at: now,
                expires_at: Until::At(now.plus(SignedDuration::days(1))),
                revoked: false,
                device_info: None,
                family_id: None,
                device_id: None,
                authn_time: None,
                revoked_reason: None,
                revoked_at: None,
                tenant_provider: None,
            })
            .await;
    }

    /// How many sessions and refresh tokens alice has.
    async fn signed_in(&self) -> (usize, usize) {
        let sessions = self.registry.active_sessions(&uid("u1")).await;
        let Ok(tokens) = self.tokens.active_tokens(&uid("u1")).await;
        (sessions.expect("the sessions").len(), tokens.len())
    }

    /// How many resets the audit trail says were made.
    fn recorded(&self) -> usize {
        let events = self.identity.events();
        let made = events.iter().filter(|e| {
            e.event_type == AuthEventType::PasswordReset
                && e.event_status == AuthEventStatus::Success
        });
        made.count()
    }

    /// The hash of the password in force.
    async fn stored(&self) -> String {
        let scope = user_scope();
        let stored = self.factors.load_factor(&scope, FactorKind::Password);
        match stored.await.expect("an answer") {
            Some(FactorConfig::Password(password)) => password.hash.to_string(),
            other => panic!("a password was expected: {other:?}"),
        }
    }
}

/// The write lands after the caller was told that the store did not answer. The
/// old password opened a session until then: it ends, and the reset has its row.
#[tokio::test(start_paused = true)]
async fn a_reset_whose_write_lands_late_ends_what_the_old_password_opened_since() {
    let slow = Slow::by(Duration::from_secs(30)).await;
    slow.sign_in(1).await;
    let before = slow.stored().await;
    let reset = slow.reset().await;
    assert!(
        matches!(reset, Err(AuthnError::ExternalService(_))),
        "{reset:?}"
    );
    assert_eq!(slow.signed_in().await, (0, 0));
    assert_eq!(slow.recorded(), 0, "nothing says it was made yet");

    slow.sign_in(2).await;
    assert_eq!(slow.signed_in().await, (1, 1));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_ne!(slow.stored().await, before, "the new password is in force");
    assert_eq!(slow.signed_in().await, (0, 0));
    assert_eq!(slow.recorded(), 1);
}

/// A write that fails late may have landed all the same: the sessions end once
/// more, and no row says that the reset was made.
#[tokio::test(start_paused = true)]
async fn a_reset_whose_write_fails_late_ends_the_sessions_again() {
    let slow = Slow::by(Duration::from_secs(30)).await;
    slow.factors.arm_save_factor_failure();
    let reset = slow.reset().await;
    assert!(
        matches!(reset, Err(AuthnError::ExternalService(_))),
        "{reset:?}"
    );
    slow.sign_in(2).await;
    assert_eq!(slow.signed_in().await, (1, 1));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(slow.signed_in().await, (0, 0));
    assert_eq!(slow.recorded(), 0);
}

/// A write that is not answered for minutes is given up: a password does not
/// change under somebody who has long signed in again.
#[tokio::test(start_paused = true)]
async fn a_reset_whose_write_is_not_answered_for_minutes_is_given_up() {
    let slow = Slow::by(Duration::from_secs(3600)).await;
    let before = slow.stored().await;
    let reset = slow.reset().await;
    assert!(
        matches!(reset, Err(AuthnError::ExternalService(_))),
        "{reset:?}"
    );
    slow.sign_in(2).await;
    tokio::time::sleep(Duration::from_secs(2 * 3600)).await;
    assert_eq!(slow.stored().await, before);
    assert_eq!(slow.signed_in().await, (1, 1));
    assert_eq!(slow.recorded(), 0);
}
