//! A refresh in flight does not bring back a credential that was revoked.

use super::test_clients::session;
use super::*;
use crate::delegated::error::DelegatedError;
use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_clock::testing::Shift;
use axess_identity::{TenantId, UserId};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use url::Url;

fn t0() -> Timestamp {
    Timestamp::from_unix_seconds(1_700_000_000).expect("fixed t0")
}

/// A token endpoint that reads the request, tells the test it arrived, and
/// answers only after the test releases it.
async fn held_token_endpoint() -> (String, Arc<Notify>, Arc<Notify>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (a, r) = (Arc::clone(&arrived), Arc::clone(&release));
    tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut buf = vec![0u8; 8192];
        let _ = sock.read(&mut buf).await;
        a.notify_one();
        r.notified().await;
        let body = r#"{"access_token":"fresh-access","refresh_token":"rotated","expires_in":3600,"token_type":"Bearer"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes()).await;
    });
    (format!("http://{addr}/token"), arrived, release)
}

/// Over a store without a compare-and-swap only the lock `revoke` takes
/// orders it after the refresh: the refresh is written by the unconditional
/// save, and the removal comes after it.
#[tokio::test]
async fn a_refresh_in_flight_does_not_revive_a_revoked_credential() {
    let (token_url, arrived, release) = held_token_endpoint().await;
    let provider = Arc::new(DelegatedProvider::new(
        "p",
        Url::parse("https://idp.example/authorize").unwrap(),
        Url::parse(&token_url).unwrap(),
        "client",
        "secret",
        Url::parse("https://example.org/callback").unwrap(),
    ));
    let store = Arc::new(NoSwap::<0>(MemoryDelegatedCredentialStore::new()));
    let (tenant, user) = (TenantId::from_bytes([1; 16]), UserId::from_bytes([2; 16]));
    store
        .save(
            &tenant,
            &user,
            StoredDelegation {
                provider: provider.name.clone(),
                registration: Some(GrantRegistration::of(&provider)),
                access_token: "stale".into(),
                refresh_token: Some("old-refresh".into()),
                expires_at: Some(t0().minus(axess_clock::SignedDuration::seconds(60))),
                scopes: vec![],
                token_type: "Bearer".to_string(),
            },
        )
        .await
        .expect("save");
    let session = Arc::new(
        session(provider.clone(), store.clone(), tenant, user)
            .with_clock(Arc::new(MockClock::at(t0()))),
    );

    let refreshing = {
        let session = Arc::clone(&session);
        tokio::spawn(async move { session.get_access_token().await })
    };
    tokio::time::timeout(Duration::from_secs(30), arrived.notified())
        .await
        .expect("the refresh reached the token endpoint");

    // One poll: the revoke runs up to where it waits, or to its end.
    let mut revoking = std::pin::pin!(session.revoke());
    let begun = std::future::poll_fn(|cx| std::task::Poll::Ready(revoking.as_mut().poll(cx))).await;
    release.notify_one();

    let refreshed = tokio::time::timeout(Duration::from_secs(30), refreshing)
        .await
        .expect("the refresh finishes")
        .expect("join")
        .expect("refresh");
    assert_eq!(refreshed, "fresh-access", "the refresh was saved");
    match begun {
        std::task::Poll::Ready(revoked) => revoked,
        std::task::Poll::Pending => tokio::time::timeout(Duration::from_secs(30), revoking)
            .await
            .expect("revoke finishes"),
    }
    .expect("revoke");

    assert!(
        matches!(
            session.get_access_token().await,
            Err(DelegatedError::NotConnected)
        ),
        "no token comes back after revoke returned"
    );
}

/// A refresh is held at the token endpoint while another process revokes: the
/// store is touched directly, so no lock of this process orders it. Whatever
/// the store, the revoke holds once the refresh ends.
#[cfg(feature = "delegated-stored-encrypted")]
#[tokio::test]
async fn a_revoke_from_another_process_survives_a_refresh_over_the_encrypted_store() {
    use crate::delegated::stored::encrypted::{
        EncryptedDelegatedCredentialStore, MemoryKeyProvider,
    };

    let (token_url, arrived, release) = held_token_endpoint().await;
    let provider = Arc::new(DelegatedProvider::new(
        "p",
        Url::parse("https://idp.example/authorize").unwrap(),
        Url::parse(&token_url).unwrap(),
        "client",
        "secret",
        Url::parse("https://example.org/callback").unwrap(),
    ));
    let keys = MemoryKeyProvider::new("k1", std::array::from_fn(|i| 7u8.wrapping_add(i as u8)))
        .expect("key");
    let store = Arc::new(EncryptedDelegatedCredentialStore::new(
        MemoryDelegatedCredentialStore::new(),
        keys,
    ));
    let (tenant, user) = (TenantId::from_bytes([1; 16]), UserId::from_bytes([2; 16]));
    store
        .save(
            &tenant,
            &user,
            StoredDelegation {
                provider: provider.name.clone(),
                registration: Some(GrantRegistration::of(&provider)),
                access_token: "stale".into(),
                refresh_token: Some("old-refresh".into()),
                expires_at: Some(t0().minus(axess_clock::SignedDuration::seconds(60))),
                scopes: vec![],
                token_type: "Bearer".to_string(),
            },
        )
        .await
        .expect("save");
    let session = Arc::new(
        session(provider.clone(), store.clone(), tenant, user)
            .with_clock(Arc::new(MockClock::at(t0()))),
    );

    let refreshing = {
        let session = Arc::clone(&session);
        tokio::spawn(async move { session.get_access_token().await })
    };
    tokio::time::timeout(Duration::from_secs(30), arrived.notified())
        .await
        .expect("the refresh reached the token endpoint");

    // The other process: straight to the store.
    store
        .revoke(&tenant, &user, &provider.name)
        .await
        .expect("revoke");
    release.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(30), refreshing).await;

    assert!(
        matches!(
            session.get_access_token().await,
            Err(DelegatedError::NotConnected)
        ),
        "the refresh did not write the row back over the revoke"
    );
}

/// A store that answers `Unsupported` explicitly still has its refresh
/// written, by the unconditional save, and the fallback is said aloud. It is
/// said once per store type, so each test has a `TEST` of its own.
struct NoSwap<const TEST: usize>(MemoryDelegatedCredentialStore);

impl<const TEST: usize> DelegatedCredentialStore for NoSwap<TEST> {
    async fn load(
        &self,
        t: &TenantId,
        u: &UserId,
        p: &str,
    ) -> Result<Option<StoredDelegation>, String> {
        self.0.load(t, u, p).await
    }
    async fn save(&self, t: &TenantId, u: &UserId, c: StoredDelegation) -> Result<(), String> {
        self.0.save(t, u, c).await
    }
    async fn save_if_unchanged(
        &self,
        _: &TenantId,
        _: &UserId,
        _: &StoredDelegation,
        _: StoredDelegation,
    ) -> Result<CredentialSwap, String> {
        Ok(CredentialSwap::Unsupported)
    }
    async fn revoke(&self, t: &TenantId, u: &UserId, p: &str) -> Result<(), String> {
        self.0.revoke(t, u, p).await
    }
}

#[tokio::test]
async fn a_store_that_answers_unsupported_still_has_its_refresh_saved() {
    let printed = axess_testing::mock_tracing::LineCapture::install();
    let (token_url, arrived, release) = held_token_endpoint().await;
    let provider = Arc::new(DelegatedProvider::new(
        "p",
        Url::parse("https://idp.example/authorize").unwrap(),
        Url::parse(&token_url).unwrap(),
        "client",
        "secret",
        Url::parse("https://example.org/callback").unwrap(),
    ));
    let store = Arc::new(NoSwap::<1>(MemoryDelegatedCredentialStore::new()));
    let (tenant, user) = (TenantId::from_bytes([1; 16]), UserId::from_bytes([2; 16]));
    store
        .save(
            &tenant,
            &user,
            StoredDelegation {
                provider: provider.name.clone(),
                registration: Some(GrantRegistration::of(&provider)),
                access_token: "stale".into(),
                refresh_token: Some("old-refresh".into()),
                expires_at: Some(t0().minus(axess_clock::SignedDuration::seconds(60))),
                scopes: vec![],
                token_type: "Bearer".to_string(),
            },
        )
        .await
        .expect("save");
    let session = Arc::new(
        session(provider.clone(), store.clone(), tenant, user)
            .with_clock(Arc::new(MockClock::at(t0()))),
    );
    let refreshing = {
        let session = Arc::clone(&session);
        tokio::spawn(async move { session.get_access_token().await })
    };
    tokio::time::timeout(Duration::from_secs(30), arrived.notified())
        .await
        .expect("the refresh reached the token endpoint");
    release.notify_one();
    let token = refreshing.await.expect("join").expect("refresh");
    assert_eq!(token, "fresh-access");
    let stored = store
        .load(&tenant, &user, &provider.name)
        .await
        .expect("load")
        .expect("present");
    assert_eq!(stored.refresh_token.as_deref(), Some("rotated"));
    let warned = printed
        .lines()
        .into_iter()
        .filter(|line| line.contains("WARN") && line.contains("save_if_unchanged"))
        .count();
    assert_eq!(
        warned,
        1,
        "the unconditional save is warned of: {}",
        printed.text()
    );
}
