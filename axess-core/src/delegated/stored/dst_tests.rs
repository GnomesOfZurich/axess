//! Deterministic tests for the grant flow and the refresh path:
//! injected RNG and clock, and single-flight refresh against a
//! rotating IdP.

use axess_clock::testing::Shift;
use std::sync::{Arc, Mutex};

use axess_clock::testing::MockClock;
use axess_clock::{SignedDuration, Timestamp};
use axess_identity::{TenantId, UserId};
use axess_rng::SecureRng;
use axess_rng::testing::MockRng;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use sha2::{Digest, Sha256};
use url::Url;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::test_clients::{exchange_client, session};
use super::*;
use crate::delegated::error::DelegatedError;

fn t0() -> Timestamp {
    Timestamp::from_unix_seconds(1_500_000_000).expect("fixed t0")
}

fn provider(server_uri: &str) -> Arc<DelegatedProvider> {
    Arc::new(DelegatedProvider::new(
        "dst-provider",
        Url::parse(&format!("{server_uri}/authorize")).unwrap(),
        Url::parse(&format!("{server_uri}/token")).unwrap(),
        "client",
        "secret",
        Url::parse("https://app.example/callback").unwrap(),
    ))
}

fn stale(refresh: &str, provider: &DelegatedProvider) -> StoredDelegation {
    StoredDelegation {
        provider: provider.name.clone(),
        registration: Some(GrantRegistration::of(provider)),
        access_token: "stale".into(),
        refresh_token: Some(refresh.into()),
        expires_at: Some(t0().minus(SignedDuration::seconds(10))),
        scopes: vec![],
        token_type: "Bearer".into(),
    }
}

fn token_body(access: &str, refresh: &str) -> serde_json::Value {
    json!({"access_token": access, "refresh_token": refresh, "expires_in": 3600})
}

#[test]
fn begin_grant_draws_verifier_then_state_from_the_injected_rng() {
    let provider = provider("https://idp.example");
    let (url, ctx) = begin_grant(&provider, &[], &MockRng::new(77)).expect("begin_grant");

    let reference = MockRng::new(77);
    let mut verifier_raw = [0u8; 32];
    let mut state_raw = [0u8; 32];
    reference.fill_bytes(&mut verifier_raw);
    reference.fill_bytes(&mut state_raw);
    let verifier = URL_SAFE_NO_PAD.encode(verifier_raw);
    let state = URL_SAFE_NO_PAD.encode(state_raw);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

    assert_eq!(&*ctx.code_verifier, verifier.as_str());
    assert_eq!(ctx.state, state);
    let q: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert_eq!(q.get("state"), Some(&state));
    assert_eq!(q.get("code_challenge"), Some(&challenge));
    assert_eq!(ctx.state.len(), 43);
    assert_ne!(&*ctx.code_verifier, ctx.state.as_str());
}

#[tokio::test]
async fn complete_grant_at_measures_expiry_from_the_supplied_instant() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(token_body("a", "r")))
        .mount(&server)
        .await;
    let provider = provider(&server.uri());
    let (_, ctx) = begin_grant(&provider, &[], &MockRng::new(1)).expect("begin_grant");
    let cred = complete_grant_at(
        &provider,
        &ctx,
        "code",
        &ctx.state,
        &exchange_client(),
        t0(),
    )
    .await
    .expect("complete");
    assert_eq!(
        cred.expires_at,
        Some(t0().plus(SignedDuration::seconds(3600)))
    );
}

#[tokio::test]
async fn complete_grant_rejects_a_state_of_the_same_length_and_a_prefix() {
    let provider = provider("https://idp.example");
    let (_, ctx) = begin_grant(&provider, &[], &MockRng::new(1)).expect("begin_grant");
    let http = exchange_client();
    let mut flipped = ctx.state.clone().into_bytes();
    flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(flipped).unwrap();
    for bad in [flipped.as_str(), &ctx.state[..ctx.state.len() - 1], ""] {
        let err = complete_grant(
            &provider,
            &ctx,
            "c",
            bad,
            &http,
            &axess_clock::testing::MockClock::at_reference(),
        )
        .await
        .expect_err("state must match exactly");
        assert!(matches!(err, DelegatedError::StateMismatch), "{bad}");
    }
}

#[tokio::test]
async fn session_refresh_expiry_follows_the_injected_clock() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(token_body("fresh", "r2")))
        .mount(&server)
        .await;
    let provider = provider(&server.uri());
    let store = Arc::new(MemoryDelegatedCredentialStore::new());
    let (tenant, user) = (TenantId::from_bytes([9; 16]), UserId::from_bytes([1; 16]));
    store
        .save(&tenant, &user, stale("r1", &provider))
        .await
        .unwrap();
    let session = session(provider.clone(), store.clone(), tenant, user)
        .with_clock(Arc::new(MockClock::at(t0())));
    assert_eq!(session.get_access_token().await.unwrap(), "fresh");
    let saved = store
        .load(&tenant, &user, &provider.name)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        saved.expires_at,
        Some(t0().plus(SignedDuration::seconds(3600)))
    );
}

/// A rotating IdP: the first redemption of `r1` succeeds, any replay is
/// `invalid_grant`. Eight concurrent callers must produce one POST.
#[tokio::test]
async fn concurrent_refreshes_redeem_a_rotating_token_once() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .and(body_string_contains("refresh_token=r1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(token_body("fresh", "r2"))
                .set_delay(std::time::Duration::from_millis(150)),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&server)
        .await;

    let provider = provider(&server.uri());
    let store = Arc::new(MemoryDelegatedCredentialStore::new());
    let (tenant, user) = (TenantId::from_bytes([9; 16]), UserId::from_bytes([2; 16]));
    store
        .save(&tenant, &user, stale("r1", &provider))
        .await
        .unwrap();
    let clock = Arc::new(MockClock::at(t0()));

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let session =
            session(provider.clone(), store.clone(), tenant, user).with_clock(clock.clone());
        tasks.push(tokio::spawn(
            async move { session.get_access_token().await },
        ));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap().expect("every caller succeeds"), "fresh");
    }
    let posts = server.received_requests().await.unwrap();
    assert_eq!(posts.len(), 1, "exactly one POST reaches the IdP");
}

/// Store that serves a scripted sequence of loads, standing in for
/// another node rotating the credential mid-refresh.
struct ScriptedStore {
    loads: Mutex<Vec<StoredDelegation>>,
}

impl DelegatedCredentialStore for ScriptedStore {
    async fn load(
        &self,
        _: &TenantId,
        _: &UserId,
        _: &str,
    ) -> Result<Option<StoredDelegation>, String> {
        let mut loads = self.loads.lock().unwrap();
        let next = if loads.len() > 1 {
            loads.remove(0)
        } else {
            loads[0].clone()
        };
        Ok(Some(next))
    }
    async fn save(&self, _: &TenantId, _: &UserId, _: StoredDelegation) -> Result<(), String> {
        Ok(())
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
    async fn revoke(&self, _: &TenantId, _: &UserId, _: &str) -> Result<(), String> {
        Ok(())
    }
}

#[tokio::test]
async fn rejected_refresh_reloads_and_uses_a_credential_another_node_rotated() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&server)
        .await;
    let provider = provider(&server.uri());
    let mut rotated = stale("r2", &provider);
    rotated.access_token = "from-other-node".into();
    rotated.expires_at = Some(t0().plus(SignedDuration::seconds(3600)));
    // Loads: initial, after the lock, then after the rejection.
    let store = Arc::new(ScriptedStore {
        loads: Mutex::new(vec![
            stale("r1", &provider),
            stale("r1", &provider),
            rotated,
        ]),
    });
    let session = session(
        provider,
        store,
        TenantId::from_bytes([9; 16]),
        UserId::from_bytes([3; 16]),
    )
    .with_clock(Arc::new(MockClock::at(t0())));
    assert_eq!(session.get_access_token().await.unwrap(), "from-other-node");
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

/// Run one `get_access_token` against a store holding `row`, with the
/// refresh skew the adopter asked for; the IdP answers a refresh with
/// `fresh`.
async fn token_with_skew(
    row: impl FnOnce(&DelegatedProvider) -> StoredDelegation,
    skew: std::time::Duration,
) -> String {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(token_body("fresh", "r2")))
        .mount(&server)
        .await;
    let provider = provider(&server.uri());
    let store = Arc::new(MemoryDelegatedCredentialStore::new());
    let (tenant, user) = (TenantId::from_bytes([9; 16]), UserId::from_bytes([1; 16]));
    store.save(&tenant, &user, row(&provider)).await.unwrap();
    let session = session(provider, store, tenant, user)
        .with_clock(Arc::new(MockClock::at(t0())))
        .with_refresh_skew(skew);
    session.get_access_token().await.unwrap()
}

#[tokio::test]
async fn a_refresh_skew_of_no_time_does_not_make_an_expired_token_fresh() {
    assert_eq!(
        token_with_skew(|p| stale("r1", p), std::time::Duration::ZERO).await,
        "fresh"
    );
}

#[tokio::test]
async fn a_huge_refresh_skew_refreshes_instead_of_panicking() {
    let row = |p: &DelegatedProvider| StoredDelegation {
        expires_at: Some(t0().plus(SignedDuration::seconds(3600))),
        ..stale("r1", p)
    };
    assert_eq!(
        token_with_skew(row, std::time::Duration::MAX).await,
        "fresh"
    );
}

#[test]
fn is_fresh_treats_no_skew_as_none_and_a_huge_one_as_stale() {
    let p = provider("https://idp.example");
    let row = stale("r1", &p);
    assert!(!row.is_fresh(t0(), std::time::Duration::ZERO));
    let live = StoredDelegation {
        expires_at: Some(t0().plus(SignedDuration::seconds(3600))),
        ..row
    };
    assert!(!live.is_fresh(t0(), std::time::Duration::MAX));
}

/// A rejected refresh is tried once more only with a refresh token another
/// node rotated in meanwhile. The rejected token itself is not sent again:
/// some IdPs revoke the whole grant when a spent token is replayed.
#[tokio::test]
async fn a_rejected_refresh_is_tried_again_only_with_a_token_another_node_rotated_in() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    for (reloaded, outcome, posts) in [("r2", Some("fresh"), 2), ("r1", None, 1)] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("refresh_token=r1"))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .and(body_string_contains("refresh_token=r2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(token_body("fresh", "r3")))
            .mount(&server)
            .await;
        let provider = provider(&server.uri());
        // Loads: initial, after the lock, then after the rejection. The last
        // is stale too, so only its refresh token decides.
        let store = Arc::new(ScriptedStore {
            loads: Mutex::new(vec![
                stale("r1", &provider),
                stale("r1", &provider),
                stale(reloaded, &provider),
            ]),
        });
        let session = StoredDelegationSession::new(
            provider,
            store,
            TenantId::from_bytes([9; 16]),
            UserId::from_bytes([4; 16]),
        )
        .expect("the default client builds")
        .with_clock(Arc::new(MockClock::at(t0())));

        let token = session.get_access_token().await;
        match outcome {
            Some(expected) => assert_eq!(token.expect("the rotated token is redeemed"), expected),
            None => assert!(
                matches!(token, Err(DelegatedError::RefreshRejected)),
                "{token:?}"
            ),
        }
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            posts,
            "reloaded: {reloaded}"
        );
    }
}

/// Of two instances that refresh one credential at once, the slower one is
/// refused while the faster one's answer is not stored yet, or finds a token a
/// third has spent since. It reads the row once more before it says that the
/// user has to connect again, and sends no rejected token a second time.
#[tokio::test]
async fn a_rejected_refresh_reads_the_row_once_more_before_it_gives_up() {
    crate::tls::install_default_provider().expect("the default provider is in force");
    for (first_read, posts) in [("r1", 1), ("r2", 2)] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({"error": "invalid_grant"})),
            )
            .mount(&server)
            .await;
        let provider = provider(&server.uri());
        let mut stored = stale("r3", &provider);
        stored.access_token = "from-other-node".into();
        stored.expires_at = Some(t0().plus(SignedDuration::seconds(3600)));
        // Loads: initial, after the lock, after the rejection, once more.
        let store = Arc::new(ScriptedStore {
            loads: Mutex::new(vec![
                stale("r1", &provider),
                stale("r1", &provider),
                stale(first_read, &provider),
                stored,
            ]),
        });
        let session = session(
            provider,
            store,
            TenantId::from_bytes([9; 16]),
            UserId::from_bytes([5; 16]),
        )
        .with_clock(Arc::new(MockClock::at(t0())));

        let token = session.get_access_token().await;
        assert_eq!(token.expect("the row stored since"), "from-other-node");
        let sent = server.received_requests().await.unwrap();
        assert_eq!(sent.len(), posts, "first read: {first_read}");
    }
}
