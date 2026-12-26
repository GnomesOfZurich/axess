//! A session made from a refresh token of a login through a tenant's own
//! provider: `oauth_for_session` reads that provider for it, as it does for
//! the login's session, and never the global provider of the same name.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc --test oauth_tenant_world refreshed_session`

use super::world::*;
use axess_core::session::data::SessionData;
use axess_core::session::extractor::AuthSession;
use axess_core::session::refresh::{Refresh, RefreshToken, RefreshTokenConfig, RefreshTokenStore};
use axess_core::session::store::SessionRegistry;
use axess_core::testing::{
    AuthSessionTestExt, MemoryRefreshTokenStore, MockRng, test_session, test_session_from,
};
use axess_factors::oauth::{MockOAuthProvider, OAuthError, keys::LOGIN_TENANT};
use serde_json::json;
use std::sync::Arc;

/// The world beside a global provider that has the tenants' provider's name,
/// and a refresh store on its clock.
async fn world_and_tokens() -> (World, MemoryRefreshTokenStore) {
    let w = world_beside_global_on(|clock| {
        MockOAuthProvider::new("sso").with_clock(Arc::new(clock.clone()))
    })
    .await;
    let store = MemoryRefreshTokenStore::new().with_clock(Arc::new(w.clock.clone()));
    (w, store)
}

/// Issue a token to `session` through the service.
async fn issued(
    w: &World,
    store: &MemoryRefreshTokenStore,
    session: &AuthSession,
) -> (String, RefreshToken) {
    w.authn
        .issue_refresh_token(session, store, &RefreshTokenConfig::default(), None, None)
        .await
        .expect("a signed-in session gets a token")
}

/// Refresh `plaintext` for acme: the session's data and the next token.
async fn refreshed(
    w: &World,
    store: &MemoryRefreshTokenStore,
    plaintext: &str,
) -> (SessionData, String) {
    use axess_clock::Clock;
    let (data, rotated) = Refresh::new(plaintext, &tenant("acme"), |_| async { true })
        .without_device_check()
        .run(
            store,
            &RefreshTokenConfig::default(),
            &MockRng::new(9),
            w.clock.now(),
        )
        .await
        .expect("the token refreshes");
    (data, rotated.expect("rotated").0)
}

/// The session a later request finds, stored from what a refresh returned.
fn session_of(data: SessionData) -> AuthSession {
    assert!(
        data.auth_state.is_authenticated(),
        "a refresh signs the user in"
    );
    test_session_from(data)
}

/// The session of `login` as a later request finds it, its record of the
/// login's tenant provider replaced by `record`: a row an earlier release
/// wrote, or one that was damaged, since no edit by key reaches the record.
async fn session_recording(w: &World, login: &Login, record: serde_json::Value) -> AuthSession {
    let mut data = login.session.data().await;
    data.custom[LOGIN_TENANT] = record;
    let session = test_session_from(data);
    w.registry
        .register(
            &login.user.id,
            &session.session_key().await,
            axess_core::Admission::immediate(),
        )
        .await
        .expect("registered");
    session
}

#[tokio::test]
async fn a_refreshed_session_reaches_the_tenants_provider_of_its_login() {
    let (w, store) = world_and_tokens().await;
    let login = tenant_login(&w.authn, &w.acme, "acme", "alice").await;
    let (first, record) = issued(&w, &store, &login.session).await;
    assert_eq!(record.tenant_provider.as_deref(), Some("sso"));

    let (_, second) = refreshed(&w, &store, &first).await;
    let (data, _) = refreshed(&w, &store, &second).await;
    let session = session_of(data);

    let scoped = w.authn.oauth_for_session(&session).await;
    assert_eq!(scoped.tenant(), Some(&tenant("acme")));
    scoped
        .revoke_oauth_token("sso", "token-after-two-refreshes", None, None)
        .await
        .expect("acme's provider revokes it");
    assert_eq!(
        requests_carrying(&w.acme, "/revoke", "token-after-two-refreshes").await,
        1,
        "the tenant's provider was not reached"
    );
}

/// A login that came through no tenant's provider says so in its token, and
/// its refreshed session reads the global registration.
#[tokio::test]
async fn a_session_of_another_login_gives_a_token_without_a_provider() {
    let (w, store) = world_and_tokens().await;
    let alice = user("alice", "acme");
    let session = test_session();
    session
        .set_authenticated(alice.id, alice.tenant_id, t0())
        .await;
    w.registry
        .register(
            &alice.id,
            &session.session_key().await,
            axess_core::Admission::immediate(),
        )
        .await;

    let (plaintext, record) = issued(&w, &store, &session).await;
    assert_eq!(record.tenant_provider, None);

    let (data, _) = refreshed(&w, &store, &plaintext).await;
    let scoped_session = session_of(data);
    let scoped = w.authn.oauth_for_session(&scoped_session).await;
    assert!(scoped.tenant().is_none() && !scoped.is_refused());
}

/// A record on the session that does not read, or that names another tenant
/// than the session's, refuses every provider there; the token it issues
/// makes no session that reads the global registration instead.
#[tokio::test]
async fn an_unreadable_login_record_still_refuses_after_a_refresh() {
    let (w, store) = world_and_tokens().await;
    for record in [
        json!("garbage"),
        json!({ "provider": "sso" }),
        json!({ "provider": "sso", "tenant": tenant("beta").to_string() }),
    ] {
        let login = tenant_login(&w.authn, &w.acme, "acme", "alice").await;
        let recorded = session_recording(&w, &login, record.clone()).await;
        let (plaintext, _) = issued(&w, &store, &recorded).await;

        let (data, next) = refreshed(&w, &store, &plaintext).await;
        let session = session_of(data);

        let scoped = w.authn.oauth_for_session(&session).await;
        assert!(scoped.is_refused(), "{record} read as a provider");
        let revoked = scoped.revoke_oauth_token("sso", "t", None, None).await;
        assert!(
            matches!(revoked, Err(OAuthError::UnknownProvider(_))),
            "{revoked:?}"
        );
        store
            .revoke_user_tokens(&login.user.id)
            .await
            .expect("revoked");
        assert!(!next.is_empty());
    }
}
