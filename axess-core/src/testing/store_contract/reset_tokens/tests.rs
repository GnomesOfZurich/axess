//! The reset-token check held against stores that read and then write, that
//! keep the user's other tokens, or that spend an expired one: each fault is
//! caught by name.

use super::*;
use crate::authn::store::IdentityLookup;
use crate::authn::{EntityState, IpPolicy, LockoutPolicy, PasswordRules, Tenant, TenantId, User};
use crate::testing::{MockIdentityStore, MockStoreError};
use std::sync::Mutex;

/// What a planted store does wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// Nothing.
    Sound,
    /// Counts the live tokens, waits, and inserts.
    CountsThenInserts,
    /// Finds the token, waits, and deletes.
    FindsThenDeletes,
    /// Deletes the spent token alone.
    KeepsTheOthers,
    /// Takes a token whose time has come.
    SpendsTheExpired,
}

/// The tokens of one user, behind a fault.
struct Planted {
    lookups: MockIdentityStore,
    tokens: Mutex<Vec<(String, Timestamp)>>,
    fault: Fault,
}

impl Planted {
    fn with(fault: Fault) -> Arc<Self> {
        Arc::new(Self {
            lookups: MockIdentityStore::new(),
            tokens: Mutex::new(Vec::new()),
            fault,
        })
    }

    fn tokens(&self) -> std::sync::MutexGuard<'_, Vec<(String, Timestamp)>> {
        self.tokens.lock().expect("no holder panicked")
    }

    fn live(&self, token_hash: &str, now: Timestamp) -> bool {
        self.tokens().iter().any(|(hash, expires_at)| {
            hash == token_hash && (*expires_at > now || self.fault == Fault::SpendsTheExpired)
        })
    }
}

impl IdentityLookup for Planted {
    type Error = MockStoreError;

    async fn find_user(&self, name: &str, tenant: &TenantId) -> Result<Option<User>, Self::Error> {
        self.lookups.find_user(name, tenant).await
    }
    async fn get_user(&self, user: &UserId) -> Result<Option<User>, Self::Error> {
        self.lookups.get_user(user).await
    }
    async fn get_tenant(&self, tenant: &TenantId) -> Result<Option<Tenant>, Self::Error> {
        self.lookups.get_tenant(tenant).await
    }
    async fn find_tenant(&self, name: &str) -> Result<Option<Tenant>, Self::Error> {
        self.lookups.find_tenant(name).await
    }
    async fn default_tenant(&self) -> Result<Tenant, Self::Error> {
        self.lookups.default_tenant().await
    }
    async fn account_status(&self, user: &UserId) -> Result<EntityState, Self::Error> {
        self.lookups.account_status(user).await
    }
    fn lockout_policy_for_tenant(&self, tenant: &TenantId) -> LockoutPolicy {
        self.lookups.lockout_policy_for_tenant(tenant)
    }
    async fn password_rules_for_tenant(
        &self,
        tenant: &TenantId,
    ) -> Result<PasswordRules, Self::Error> {
        self.lookups.password_rules_for_tenant(tenant).await
    }
    async fn ip_policy_for_tenant(&self, tenant: &TenantId) -> Result<IpPolicy, Self::Error> {
        self.lookups.ip_policy_for_tenant(tenant).await
    }
}

impl IdentityPasswordReset for Planted {
    async fn store_reset_token(
        &self,
        _: &UserId,
        token_hash: &str,
        expires_at: Timestamp,
        now: Timestamp,
        max_live: usize,
    ) -> Result<bool, Self::Error> {
        if self.fault == Fault::CountsThenInserts {
            let room = self.tokens().iter().filter(|(_, at)| *at > now).count() < max_live;
            tokio::task::yield_now().await;
            std::thread::sleep(std::time::Duration::from_millis(5));
            if !room && !self.live(token_hash, now) {
                return Ok(false);
            }
        }
        let mut tokens = self.tokens();
        tokens.retain(|(_, at)| *at > now);
        if tokens.iter().any(|(hash, _)| hash == token_hash) {
            return Ok(true);
        }
        if tokens.len() >= max_live && self.fault != Fault::CountsThenInserts {
            return Ok(false);
        }
        tokens.push((token_hash.to_owned(), expires_at));
        Ok(true)
    }

    async fn verify_reset_token(
        &self,
        _: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> Result<bool, Self::Error> {
        if self.fault == Fault::FindsThenDeletes {
            let found = self.live(token_hash, now);
            std::thread::sleep(std::time::Duration::from_millis(5));
            if found {
                self.tokens().clear();
            }
            return Ok(found);
        }
        let expired_counts = self.fault == Fault::SpendsTheExpired;
        let mut tokens = self.tokens();
        let found = tokens
            .iter()
            .any(|(hash, at)| hash == token_hash && (*at > now || expired_counts));
        if found {
            let spent_alone = self.fault == Fault::KeepsTheOthers;
            tokens.retain(|(hash, _)| spent_alone && hash != token_hash);
        }
        Ok(found)
    }

    async fn check_reset_token(
        &self,
        _: &UserId,
        token_hash: &str,
        now: Timestamp,
    ) -> Result<bool, Self::Error> {
        Ok(self.live(token_hash, now))
    }
}

async fn check_a_store_with(fault: Fault) {
    let user = UserId::new(&axess_rng::SystemRng);
    assert_reset_token_contract(Planted::with(fault), &user).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mock_store_and_a_sound_one_pass() {
    let user = UserId::new(&axess_rng::SystemRng);
    assert_reset_token_contract(Arc::new(MockIdentityStore::new()), &user).await;
    check_a_store_with(Fault::Sound).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "counting and inserting must be one step")]
async fn a_store_that_counts_and_then_inserts_is_caught() {
    check_a_store_with(Fault::CountsThenInserts).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "finding it and deleting it must be one step")]
async fn a_store_that_finds_and_then_deletes_is_caught() {
    check_a_store_with(Fault::FindsThenDeletes).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "must take every token of the user with it")]
async fn a_store_that_keeps_the_other_tokens_is_caught() {
    check_a_store_with(Fault::KeepsTheOthers).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "must be dead at the instant it expires")]
async fn a_store_that_spends_an_expired_token_is_caught() {
    check_a_store_with(Fault::SpendsTheExpired).await;
}

#[tokio::test]
#[should_panic(expected = "needs a multi-thread runtime")]
async fn a_runtime_of_one_thread_is_refused() {
    check_a_store_with(Fault::Sound).await;
}
