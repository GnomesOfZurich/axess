//! The registration a credential was granted through is authenticated with
//! its envelopes: a row moved under another registration does not open, and
//! a row sealed before the registration was bound opens as granted through
//! none, which a session never uses.

use super::*;
use crate::delegated::error::DelegatedError;
use crate::delegated::stored::credential::MemoryDelegatedCredentialStore;
use crate::delegated::stored::test_clients::session;
use crate::delegated::stored::{DelegatedProvider, GrantRegistration, StoredDelegationSession};
use axess_clock::Timestamp;
use url::Url;
use wiremock::MockServer;

fn tenant() -> TenantId {
    TenantId::from_bytes([1u8; 16])
}

fn user() -> UserId {
    UserId::from_bytes([2u8; 16])
}

/// A `mail` registration whose token endpoint is `server`'s.
fn mail(server: &MockServer, client_id: &str) -> DelegatedProvider {
    DelegatedProvider::new(
        "mail",
        Url::parse("https://idp.example/authorize").unwrap(),
        Url::parse(&format!("{}/token", server.uri())).unwrap(),
        client_id,
        "secret",
        Url::parse("https://example.org/callback").unwrap(),
    )
}

/// A credential granted through `registration`, fresh until 2030.
fn granted_through(registration: Option<GrantRegistration>) -> StoredDelegation {
    StoredDelegation {
        provider: "mail".to_string(),
        registration,
        access_token: ZeroizedString::from("at-plaintext"),
        refresh_token: Some(ZeroizedString::from("rt-plaintext")),
        expires_at: Some(Timestamp::from_utc(2030, 1, 1, 0, 0, 0).unwrap()),
        scopes: vec!["mail.read".to_string()],
        token_type: "Bearer".to_string(),
    }
}

type Store = EncryptedDelegatedCredentialStore<MemoryDelegatedCredentialStore, MemoryKeyProvider>;

fn store() -> Store {
    let keys = MemoryKeyProvider::new("k1", test_key(31)).expect("valid key");
    EncryptedDelegatedCredentialStore::new(MemoryDelegatedCredentialStore::new(), keys)
}

async fn raw(store: &Store) -> StoredDelegation {
    store
        .inner()
        .load(&tenant(), &user(), "mail")
        .await
        .expect("inner load")
        .expect("present")
}

/// The access token a session built with `provider` gets from `store`, on a
/// clock before the credential's expiry.
async fn token_from(store: Store, provider: DelegatedProvider) -> Result<String, DelegatedError> {
    let clock = axess_clock::testing::MockClock::at_reference();
    session(Arc::new(provider), Arc::new(store), tenant(), user())
        .with_clock(Arc::new(clock))
        .get_access_token()
        .await
}

/// A sealed row whose clear registration is rewritten, to another
/// registration of the same name or to none, fails to open: the envelopes
/// were sealed for the registration the credential was granted through. The
/// row as it was sealed opens, with that registration.
#[tokio::test]
async fn a_row_moved_under_another_registration_fails_to_open() {
    let server = MockServer::start().await;
    let own = GrantRegistration::of(&mail(&server, "acme-client"));
    let other = GrantRegistration::of(&mail(&server, "beta-client"));
    let store = store();
    store
        .save(&tenant(), &user(), granted_through(Some(own.clone())))
        .await
        .expect("save");
    let sealed = raw(&store).await;

    for moved in [Some(other), None] {
        store
            .inner()
            .save(
                &tenant(),
                &user(),
                StoredDelegation {
                    registration: moved.clone(),
                    ..sealed.clone()
                },
            )
            .await
            .expect("inner save");
        let opened = store.load(&tenant(), &user(), "mail").await;
        assert!(
            opened.as_ref().is_err_and(|e| e.contains("decrypt")),
            "a row moved under {moved:?} opened: {opened:?}"
        );
    }

    store
        .inner()
        .save(&tenant(), &user(), sealed)
        .await
        .expect("inner save");
    let opened = store
        .load(&tenant(), &user(), "mail")
        .await
        .expect("the row as sealed")
        .expect("present");
    assert_eq!(opened.registration, Some(own));
}

/// A row sealed in the format before the registration was bound (`v3`)
/// opens with its tokens and expiry but as granted through no registration,
/// whatever registration is written beside it; a session refuses it and
/// sends nothing. The same credential sealed now is used.
#[tokio::test]
async fn a_row_sealed_before_the_registration_was_bound_is_not_used() {
    let server = MockServer::start().await;
    let own = GrantRegistration::of(&mail(&server, "acme-client"));
    let current = CurrentKey {
        key_id: Arc::from("k1"),
        key: Arc::new(EncryptionKey::from_bytes(test_key(31))),
    };
    let plain = granted_through(Some(own.clone()));
    let v3 = |field: &[u8], text: &str| {
        let aad = build_aad_v3(
            "mail",
            &tenant(),
            &user(),
            field,
            &plain.scopes,
            &plain.token_type,
            plain.expires_at,
        );
        let sealed = encrypt_envelope(&current, &axess_rng::SystemRng, text, &aad).unwrap();
        ZeroizedString::from(sealed.replacen("v4.", "v3.", 1))
    };
    let before = StoredDelegation {
        access_token: v3(FIELD_ACCESS, "at-plaintext"),
        refresh_token: Some(v3(FIELD_REFRESH, "rt-plaintext")),
        ..plain.clone()
    };

    let legacy = store();
    legacy
        .inner()
        .save(&tenant(), &user(), before)
        .await
        .expect("inner save");
    let opened = legacy
        .load(&tenant(), &user(), "mail")
        .await
        .expect("a v3 row opens")
        .expect("present");
    assert_eq!(&*opened.access_token, "at-plaintext");
    assert_eq!(opened.expires_at, plain.expires_at, "its expiry is bound");
    assert_eq!(opened.registration, None, "its registration is not");
    let refused = token_from(legacy, mail(&server, "acme-client")).await;
    assert!(
        matches!(&refused, Err(DelegatedError::RegistrationMismatch { provider }) if provider == "mail"),
        "{refused:?}"
    );

    let now = store();
    now.save(&tenant(), &user(), plain).await.expect("save");
    let token = token_from(now, mail(&server, "acme-client"))
        .await
        .expect("sealed with its registration");
    assert_eq!(token, "at-plaintext");
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "nothing is sent: one row is refused, the other fresh"
    );
}

/// The registration counts only when every envelope of the row covers it.
/// One field sealed before it was bound (`v3`), alone or beside a current
/// one, leaves the row granted through none, and the read that re-seals the
/// row does not vouch for the registration that was written beside it.
#[tokio::test]
async fn one_field_sealed_before_the_registration_was_bound_unbinds_the_row() {
    let own = GrantRegistration {
        provider: "mail".to_string(),
        fingerprint: "acme-registration".to_string(),
    };
    let plain = granted_through(Some(own.clone()));
    let current = CurrentKey {
        key_id: Arc::from("k1"),
        key: Arc::new(EncryptionKey::from_bytes(test_key(31))),
    };
    let v3 = |field: &[u8], text: &str| {
        let aad = build_aad_v3(
            "mail",
            &tenant(),
            &user(),
            field,
            &plain.scopes,
            &plain.token_type,
            plain.expires_at,
        );
        let sealed = encrypt_envelope(&current, &axess_rng::SystemRng, text, &aad).unwrap();
        ZeroizedString::from(sealed.replacen("v4.", "v3.", 1))
    };
    let writer = store();
    writer
        .save(&tenant(), &user(), plain.clone())
        .await
        .expect("save");
    let sealed = raw(&writer).await;

    let whole = writer
        .load(&tenant(), &user(), "mail")
        .await
        .expect("load")
        .expect("present");
    assert_eq!(whole.registration, Some(own), "both fields bind it");

    let rows = [
        (
            "a v3 access token alone",
            StoredDelegation {
                access_token: v3(FIELD_ACCESS, "at-plaintext"),
                refresh_token: None,
                ..sealed.clone()
            },
        ),
        (
            "a v3 access token beside a current refresh token",
            StoredDelegation {
                access_token: v3(FIELD_ACCESS, "at-plaintext"),
                ..sealed.clone()
            },
        ),
        (
            "a v3 refresh token beside a current access token",
            StoredDelegation {
                refresh_token: Some(v3(FIELD_REFRESH, "rt-plaintext")),
                ..sealed.clone()
            },
        ),
    ];
    for (case, row) in rows {
        let reader = store();
        reader
            .inner()
            .save(&tenant(), &user(), row)
            .await
            .expect("inner save");
        let opened = reader
            .load(&tenant(), &user(), "mail")
            .await
            .expect("the row opens")
            .expect("present");
        assert_eq!(&*opened.access_token, "at-plaintext", "{case}");
        assert_eq!(opened.registration, None, "{case}");

        let resealed = raw(&reader).await;
        assert!((*resealed.access_token).starts_with("v4.k1."), "{case}");
        assert_eq!(resealed.registration, None, "{case}: re-sealed");
    }
}

/// Resolves every stored key, and names no current one while `out` is set:
/// a KMS that answers reads and refuses the call for the write key.
struct WriteKeyOutage {
    keys: MemoryKeyProvider,
    out: Arc<std::sync::atomic::AtomicBool>,
}

impl KeyProvider for WriteKeyOutage {
    fn current(&self) -> Result<CurrentKey, KeyProviderError> {
        if self.out.load(Ordering::SeqCst) {
            return Err(KeyProviderError::Failed("no current key".into()));
        }
        self.keys.current()
    }
    fn resolve(&self, key_id: &str) -> Result<Option<Arc<EncryptionKey>>, KeyProviderError> {
        self.keys.resolve(key_id)
    }
}

/// An IdP that rotates redeems a refresh token once. A refresh asked for while
/// the store cannot seal its answer is refused before the token is sent: once
/// the key is back, the user has a token again.
#[tokio::test]
async fn a_refresh_during_a_write_key_outage_does_not_cost_the_connection() {
    use axess_clock::testing::MockClock;
    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, ResponseTemplate};

    crate::tls::install_default_provider().expect("the default provider is in force");
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("refresh_token=rt-plaintext"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "fresh",
            "refresh_token": "rotated",
            "expires_in": 3600,
            "token_type": "Bearer",
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(
            ResponseTemplate::new(400).set_body_json(serde_json::json!({"error": "invalid_grant"})),
        )
        .mount(&server)
        .await;

    let provider = mail(&server, "acme-client");
    let expired = StoredDelegation {
        expires_at: Some(MockClock::reference_time()),
        ..granted_through(Some(GrantRegistration::of(&provider)))
    };
    let out = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let keys = WriteKeyOutage {
        keys: MemoryKeyProvider::new("k1", test_key(31)).expect("valid key"),
        out: Arc::clone(&out),
    };
    let store = EncryptedDelegatedCredentialStore::new(MemoryDelegatedCredentialStore::new(), keys);
    store.save(&tenant(), &user(), expired).await.expect("save");
    let session =
        StoredDelegationSession::new(Arc::new(provider), Arc::new(store), tenant(), user())
            .expect("the default client builds")
            .with_clock(Arc::new(MockClock::at_reference()));

    out.store(true, Ordering::SeqCst);
    let during = session.get_access_token().await;
    out.store(false, Ordering::SeqCst);
    let after = session.get_access_token().await;

    assert!(
        matches!(during, Err(DelegatedError::Store(_))),
        "{during:?}"
    );
    assert!(after.is_ok(), "the connection is lost: {after:?}");
}
