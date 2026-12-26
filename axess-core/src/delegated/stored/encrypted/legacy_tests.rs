//! Reading `v1` envelopes, re-sealing a row on load without overwriting a
//! rotation that landed in between, and rows whose two fields are sealed
//! under different keys or envelope versions.

use super::*;
use crate::delegated::stored::credential::MemoryDelegatedCredentialStore;
use crate::session::crypto::LegacyBlobs;
use axess_clock::Timestamp;
use std::sync::Mutex;

fn tenant() -> TenantId {
    TenantId::from_bytes([1u8; 16])
}

fn user() -> UserId {
    UserId::from_bytes([2u8; 16])
}

fn credential() -> StoredDelegation {
    StoredDelegation {
        provider: "gmail".to_string(),
        registration: Some(crate::delegated::stored::GrantRegistration {
            provider: "gmail".to_string(),
            fingerprint: "gmail-registration".to_string(),
        }),
        access_token: ZeroizedString::from("at-plaintext"),
        refresh_token: Some(ZeroizedString::from("rt-plaintext")),
        expires_at: Some(Timestamp::from_utc(2030, 1, 1, 0, 0, 0).unwrap()),
        scopes: vec!["gmail.send".to_string()],
        token_type: "Bearer".to_string(),
    }
}

fn keys() -> MemoryKeyProvider {
    MemoryKeyProvider::new("k2", test_key(2))
        .unwrap()
        .with_historical("k1", test_key(1))
        .unwrap()
}

/// A row as the previous release wrote it: `v1`, sealed under the retired key.
fn v1_row() -> StoredDelegation {
    let old = CurrentKey {
        key_id: Arc::from("k1"),
        key: Arc::new(EncryptionKey::from_bytes(test_key(1))),
    };
    let rng = axess_rng::SystemRng;
    let v1 = |env: String| env.replacen("v4.", "v1.", 1);
    let aad_a = build_aad("gmail", &tenant(), &user(), FIELD_ACCESS);
    let aad_r = build_aad("gmail", &tenant(), &user(), FIELD_REFRESH);
    StoredDelegation {
        access_token: ZeroizedString::from(v1(encrypt_envelope(
            &old,
            &rng,
            "at-plaintext",
            &aad_a,
        )
        .unwrap())),
        refresh_token: Some(ZeroizedString::from(v1(encrypt_envelope(
            &old,
            &rng,
            "rt-plaintext",
            &aad_r,
        )
        .unwrap()))),
        ..credential()
    }
}

/// A row in the current format under the retired key: the row a load
/// re-seals.
fn retired_key_row() -> StoredDelegation {
    let expires_at = credential().expires_at;
    StoredDelegation {
        access_token: current_field("k1", 1, FIELD_ACCESS, "at-plaintext", expires_at),
        refresh_token: Some(current_field(
            "k1",
            1,
            FIELD_REFRESH,
            "rt-plaintext",
            expires_at,
        )),
        ..credential()
    }
}

async fn raw(inner: &impl DelegatedCredentialStore) -> StoredDelegation {
    inner
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn a_v1_envelope_is_refused_by_default_and_read_under_accept() {
    let inner = MemoryDelegatedCredentialStore::new();
    inner.save(&tenant(), &user(), v1_row()).await.unwrap();
    let open = EncryptedDelegatedCredentialStore::new(inner, keys())
        .with_legacy_envelopes(LegacyBlobs::Accept)
        .without_reseal_on_load();
    let loaded = open
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*loaded.access_token, "at-plaintext");

    let inner = MemoryDelegatedCredentialStore::new();
    inner.save(&tenant(), &user(), v1_row()).await.unwrap();
    let strict = EncryptedDelegatedCredentialStore::new(inner, keys())
        .with_legacy_envelopes(LegacyBlobs::Reject);
    let err = strict.load(&tenant(), &user(), "gmail").await.unwrap_err();
    assert!(err.contains("v1 envelope is refused"), "{err}");
}

/// Rejecting v1 does not touch a v2 row.
#[tokio::test]
async fn rejecting_legacy_envelopes_still_reads_v2() {
    let store =
        EncryptedDelegatedCredentialStore::new(MemoryDelegatedCredentialStore::new(), keys())
            .with_legacy_envelopes(LegacyBlobs::Reject);
    store.save(&tenant(), &user(), credential()).await.unwrap();
    let loaded = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*loaded.access_token, "at-plaintext");
}

#[tokio::test]
async fn reseal_on_load_can_be_turned_off() {
    let resealing = store_holding(retired_key_row()).await;
    resealing.load(&tenant(), &user(), "gmail").await.unwrap();
    assert!((*raw(resealing.inner()).await.access_token).starts_with("v4.k2."));

    let store = store_holding(retired_key_row())
        .await
        .without_reseal_on_load();
    store.load(&tenant(), &user(), "gmail").await.unwrap();
    assert!((*raw(store.inner()).await.access_token).starts_with("v4.k1."));
}

/// Wraps a memory store and, on the first `load`, plays another request that
/// rotates the credential after the loader has read it.
struct RotatesAfterLoad {
    inner: MemoryDelegatedCredentialStore,
    rotate_to: Mutex<Option<StoredDelegation>>,
}

impl DelegatedCredentialStore for RotatesAfterLoad {
    async fn load(
        &self,
        tenant: &TenantId,
        user: &UserId,
        provider: &str,
    ) -> Result<Option<StoredDelegation>, String> {
        let read = self.inner.load(tenant, user, provider).await?;
        let rotated = self.rotate_to.lock().unwrap().take();
        if let Some(rotated) = rotated {
            self.inner.save(tenant, user, rotated).await?;
        }
        Ok(read)
    }
    async fn save(&self, t: &TenantId, u: &UserId, c: StoredDelegation) -> Result<(), String> {
        self.inner.save(t, u, c).await
    }
    async fn save_if_unchanged(
        &self,
        t: &TenantId,
        u: &UserId,
        expected: &StoredDelegation,
        replacement: StoredDelegation,
    ) -> Result<CredentialSwap, String> {
        self.inner
            .save_if_unchanged(t, u, expected, replacement)
            .await
    }
    async fn revoke(&self, t: &TenantId, u: &UserId, p: &str) -> Result<(), String> {
        self.inner.revoke(t, u, p).await
    }
}

/// The re-seal is a compare-and-swap: a refresh token another request wrote
/// between the load and the re-seal survives, instead of being replaced by
/// the older token the load held.
#[tokio::test]
async fn a_reseal_does_not_overwrite_a_token_rotated_since_the_load() {
    let rotated = StoredDelegation {
        refresh_token: Some(ZeroizedString::from("v4.k2.rotated-by-another-request")),
        ..retired_key_row()
    };
    // Without the rotation the same load does re-seal the row.
    for (rotate_to, expected) in [
        (Some(rotated), "v4.k2.rotated-by-another-request"),
        (None, "v4.k2."),
    ] {
        let raced = rotate_to.is_some();
        let inner = MemoryDelegatedCredentialStore::new();
        inner
            .save(&tenant(), &user(), retired_key_row())
            .await
            .unwrap();
        let racing = RotatesAfterLoad {
            inner,
            rotate_to: Mutex::new(rotate_to),
        };
        let store = EncryptedDelegatedCredentialStore::new(racing, keys());

        let loaded = store
            .load(&tenant(), &user(), "gmail")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(loaded.refresh_token.as_deref(), Some("rt-plaintext"));

        let stored = raw(store.inner()).await;
        assert!(
            stored
                .refresh_token
                .as_deref()
                .is_some_and(|sealed| sealed.starts_with(expected)),
            "raced: {raced}, stored: {:?}",
            stored.refresh_token.as_deref()
        );
    }
}

/// A store without a compare-and-swap.
struct NoSwap(MemoryDelegatedCredentialStore);

impl DelegatedCredentialStore for NoSwap {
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

/// A store without a compare-and-swap is never re-sealed: the row a store
/// with one gets back under the current key stays as it was.
#[tokio::test]
async fn a_store_without_a_swap_is_not_resealed() {
    let swapping = store_holding(retired_key_row()).await;
    swapping.load(&tenant(), &user(), "gmail").await.unwrap();
    assert!((*raw(swapping.inner()).await.access_token).starts_with("v4.k2."));

    let inner = NoSwap(MemoryDelegatedCredentialStore::new());
    inner
        .save(&tenant(), &user(), retired_key_row())
        .await
        .unwrap();
    let store = EncryptedDelegatedCredentialStore::new(inner, keys());
    store.load(&tenant(), &user(), "gmail").await.unwrap();
    assert!((*raw(store.inner()).await.access_token).starts_with("v4.k1."));
}

/// A provider that resolves every stored key but cannot name a current one:
/// the KMS answers reads and refuses the call that picks the key for writes.
struct CurrentFails(MemoryKeyProvider);

impl KeyProvider for CurrentFails {
    fn current(&self) -> Result<CurrentKey, KeyProviderError> {
        Err(KeyProviderError::Failed("no current key".into()))
    }
    fn resolve(&self, key_id: &str) -> Result<Option<Arc<EncryptionKey>>, KeyProviderError> {
        self.0.resolve(key_id)
    }
}

/// A load needs the key the row was sealed under, not the current one; the
/// current key is wanted only for the re-seal, which is skipped when it
/// cannot be had.
#[tokio::test]
async fn a_load_decrypts_under_the_stored_key_when_no_current_key_can_be_had() {
    let sealed_as =
        EncryptedDelegatedCredentialStore::new(MemoryDelegatedCredentialStore::new(), keys())
            .seal(&tenant(), &user(), credential())
            .unwrap();
    let inner = MemoryDelegatedCredentialStore::new();
    inner
        .save(&tenant(), &user(), sealed_as.clone())
        .await
        .unwrap();

    let reader = EncryptedDelegatedCredentialStore::new(inner, CurrentFails(keys()));
    let loaded = reader
        .load(&tenant(), &user(), "gmail")
        .await
        .expect("the stored key id still decrypts")
        .expect("row present");
    assert_eq!(&*loaded.access_token, "at-plaintext");
    assert_eq!(
        &*raw(reader.inner()).await.access_token,
        &*sealed_as.access_token,
        "no re-seal without a current key"
    );
}

/// A row as the previous release wrote it: `v2`, whose AAD does not cover
/// `expires_at`, with the expiry far in the future.
fn v2_row_with_far_expiry() -> StoredDelegation {
    let current = CurrentKey {
        key_id: Arc::from("k2"),
        key: Arc::new(EncryptionKey::from_bytes(test_key(2))),
    };
    let rng = axess_rng::SystemRng;
    let v2 = |env: String| env.replacen("v4.", "v2.", 1);
    let cred = credential();
    let aad =
        |field: &[u8]| build_aad_v2("gmail", &tenant(), &user(), field, &cred.scopes, "Bearer");
    StoredDelegation {
        access_token: ZeroizedString::from(v2(encrypt_envelope(
            &current,
            &rng,
            "at-plaintext",
            &aad(FIELD_ACCESS),
        )
        .unwrap())),
        refresh_token: Some(ZeroizedString::from(v2(encrypt_envelope(
            &current,
            &rng,
            "rt-plaintext",
            &aad(FIELD_REFRESH),
        )
        .unwrap()))),
        expires_at: Some(Timestamp::from_utc(2999, 1, 1, 0, 0, 0).unwrap()),
        ..cred
    }
}

/// A `v2` row's expiry is not authenticated, so a store writer could have
/// moved it. The row loads as expired (and as granted through no
/// registration, so the user grants again) and is not re-sealed, which would have
/// vouched for the unauthenticated value.
#[tokio::test]
async fn a_v2_row_loads_as_expired_and_is_not_resealed() {
    let inner = MemoryDelegatedCredentialStore::new();
    inner
        .save(&tenant(), &user(), v2_row_with_far_expiry())
        .await
        .unwrap();
    let store = EncryptedDelegatedCredentialStore::new(inner, keys());

    let loaded = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*loaded.access_token, "at-plaintext");
    assert!(
        !loaded.is_fresh(
            axess_clock::testing::MockClock::reference_time(),
            std::time::Duration::ZERO
        ),
        "an unauthenticated expiry must not read as fresh: {:?}",
        loaded.expires_at
    );
    assert!(
        (*raw(store.inner()).await.access_token).starts_with("v2.k2."),
        "the v2 row is left as it was"
    );

    let mut refreshed = loaded;
    refreshed.expires_at = Some(Timestamp::from_utc(2030, 1, 1, 0, 0, 0).unwrap());
    store.save(&tenant(), &user(), refreshed).await.unwrap();
    assert!((*raw(store.inner()).await.access_token).starts_with("v4.k2."));
}

// ── Rows whose two fields are sealed apart ───────────────────────────────────

/// An expiry far in the future, as a store writer would move it to.
fn far_expiry() -> Option<Timestamp> {
    Some(Timestamp::from_utc(2999, 1, 1, 0, 0, 0).unwrap())
}

/// One field as the current envelope version seals it, bound to
/// `expires_at` and the fixture's registration, under the key `id`
/// (`test_key(seed)`).
fn current_field(
    id: &str,
    seed: u8,
    field: &[u8],
    plain: &str,
    expires_at: Option<Timestamp>,
) -> ZeroizedString {
    let key = CurrentKey {
        key_id: Arc::from(id),
        key: Arc::new(EncryptionKey::from_bytes(test_key(seed))),
    };
    let row = StoredDelegation {
        expires_at,
        ..credential()
    };
    let aad = build_aad_v4("gmail", &tenant(), &user(), field, &row);
    ZeroizedString::from(encrypt_envelope(&key, &axess_rng::SystemRng, plain, &aad).unwrap())
}

async fn store_holding(
    row: StoredDelegation,
) -> EncryptedDelegatedCredentialStore<MemoryDelegatedCredentialStore, MemoryKeyProvider> {
    let inner = MemoryDelegatedCredentialStore::new();
    inner.save(&tenant(), &user(), row).await.unwrap();
    EncryptedDelegatedCredentialStore::new(inner, keys())
}

fn reads_as_fresh(row: &StoredDelegation) -> bool {
    row.is_fresh(
        axess_clock::testing::MockClock::reference_time(),
        std::time::Duration::ZERO,
    )
}

/// A row with no refresh token, sealed under a retired key, is re-sealed
/// under the current key on load: the access token alone makes it stale.
#[tokio::test]
async fn an_access_token_alone_under_a_retired_key_is_resealed_on_load() {
    let expires_at = credential().expires_at;
    let store = store_holding(StoredDelegation {
        access_token: current_field("k1", 1, FIELD_ACCESS, "at-plaintext", expires_at),
        refresh_token: None,
        ..credential()
    })
    .await;

    let loaded = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*loaded.access_token, "at-plaintext");
    assert!(reads_as_fresh(&loaded), "{:?}", loaded.expires_at);
    assert!((*raw(store.inner()).await.access_token).starts_with("v4.k2."));
}

/// One field under a retired key is enough: a refresh token sealed under it,
/// beside an access token under the current key, is re-sealed on load.
#[tokio::test]
async fn a_refresh_token_under_a_retired_key_is_resealed_on_load() {
    let expires_at = credential().expires_at;
    let store = store_holding(StoredDelegation {
        access_token: current_field("k2", 2, FIELD_ACCESS, "at-plaintext", expires_at),
        refresh_token: Some(current_field(
            "k1",
            1,
            FIELD_REFRESH,
            "rt-plaintext",
            expires_at,
        )),
        ..credential()
    })
    .await;

    let loaded = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.refresh_token.as_deref(), Some("rt-plaintext"));
    let stored = raw(store.inner()).await;
    assert!(
        stored
            .refresh_token
            .as_deref()
            .is_some_and(|sealed| sealed.starts_with("v4.k2.")),
        "the refresh token is still under the retired key"
    );
}

/// A `v2` access token with no refresh token beside it: the expiry is not
/// authenticated, so the row reads as expired and is left as it was.
#[tokio::test]
async fn a_v2_access_token_alone_reads_as_expired_and_is_not_resealed() {
    let store = store_holding(StoredDelegation {
        refresh_token: None,
        ..v2_row_with_far_expiry()
    })
    .await;

    let loaded = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*loaded.access_token, "at-plaintext");
    assert!(!reads_as_fresh(&loaded), "{:?}", loaded.expires_at);
    assert!((*raw(store.inner()).await.access_token).starts_with("v2.k2."));
}

/// Every field has to cover the expiry: a `v2` refresh token beside an
/// access token that does cover it still reads as expired, and the row is
/// left as it was.
#[tokio::test]
async fn a_v2_refresh_token_beside_a_current_access_token_reads_as_expired() {
    let store = store_holding(StoredDelegation {
        access_token: current_field("k2", 2, FIELD_ACCESS, "at-plaintext", far_expiry()),
        ..v2_row_with_far_expiry()
    })
    .await;

    let loaded = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.refresh_token.as_deref(), Some("rt-plaintext"));
    assert!(!reads_as_fresh(&loaded), "{:?}", loaded.expires_at);
    let stored = raw(store.inner()).await;
    assert!(
        stored
            .refresh_token
            .as_deref()
            .is_some_and(|sealed| sealed.starts_with("v2.k2.")),
        "the row was re-sealed, which vouches for an expiry nobody authenticated"
    );
}

/// The swap through the encrypting store compares what the rows open to: it
/// saves over the row the caller read, and leaves a row that has changed
/// since, or that is gone.
#[tokio::test]
async fn a_swap_saves_over_the_row_the_caller_read_and_leaves_a_changed_one() {
    let store =
        EncryptedDelegatedCredentialStore::new(MemoryDelegatedCredentialStore::new(), keys());
    let with_access = |token: &str| StoredDelegation {
        access_token: ZeroizedString::from(token),
        ..credential()
    };

    let gone = store
        .save_if_unchanged(&tenant(), &user(), &credential(), with_access("at-first"))
        .await
        .unwrap();
    assert_eq!(gone, CredentialSwap::Changed, "no row to swap against");
    assert!(
        store
            .load(&tenant(), &user(), "gmail")
            .await
            .unwrap()
            .is_none()
    );

    store.save(&tenant(), &user(), credential()).await.unwrap();
    let read = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    let saved = store
        .save_if_unchanged(&tenant(), &user(), &read, with_access("at-rotated"))
        .await
        .unwrap();
    assert_eq!(saved, CredentialSwap::Saved);

    let late = store
        .save_if_unchanged(&tenant(), &user(), &read, with_access("at-late"))
        .await
        .unwrap();
    assert_eq!(late, CredentialSwap::Changed);
    let held = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*held.access_token, "at-rotated");
}

/// Another request's load that seals the same credential anew between the
/// swap's read and its write changes nothing the caller read: the swap
/// saves. Answered as changed, it would drop the refresh token the identity
/// provider has just issued, and the old one is spent.
#[tokio::test]
async fn a_swap_saves_over_a_row_sealed_anew_meanwhile() {
    let sealed = || async {
        let store =
            EncryptedDelegatedCredentialStore::new(MemoryDelegatedCredentialStore::new(), keys());
        store.save(&tenant(), &user(), credential()).await.unwrap();
        raw(store.inner()).await
    };
    let inner = MemoryDelegatedCredentialStore::new();
    inner
        .save(&tenant(), &user(), sealed().await)
        .await
        .unwrap();
    let racing = RotatesAfterLoad {
        inner,
        rotate_to: Mutex::new(Some(sealed().await)),
    };
    let store = EncryptedDelegatedCredentialStore::new(racing, keys());

    let rotated = StoredDelegation {
        refresh_token: Some(ZeroizedString::from("rt-rotated")),
        ..credential()
    };

    let swap = store
        .save_if_unchanged(&tenant(), &user(), &credential(), rotated)
        .await
        .unwrap();

    assert_eq!(swap, CredentialSwap::Saved);
    let held = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.refresh_token.as_deref(), Some("rt-rotated"));
}

/// The migration window ends: a `v1` row is read up to the cutoff and
/// refused at it and after it. A window that stayed open would go on reading
/// scopes and a token type nobody authenticated.
#[tokio::test]
async fn a_v1_envelope_is_read_until_the_cutoff_and_refused_from_it_on() {
    use axess_clock::testing::{MockClock, Shift};
    let second = axess_clock::SignedDuration::seconds(1);
    let cutoff = MockClock::reference_time().plus(axess_clock::SignedDuration::hours(1));
    let clock = MockClock::at_reference();
    let store = store_holding(v1_row())
        .await
        .with_legacy_envelopes(LegacyBlobs::AcceptUntil(cutoff))
        .with_clock(Arc::new(clock.clone()));

    for (now, readable) in [
        (cutoff.minus(second), true),
        (cutoff, false),
        (cutoff.plus(second), false),
    ] {
        clock.set(now);
        let loaded = store.load(&tenant(), &user(), "gmail").await;
        if readable {
            let row = loaded.expect("inside the window").expect("present");
            assert_eq!(&*row.access_token, "at-plaintext");
        } else {
            let refused = loaded.expect_err("the window is over");
            assert!(refused.contains("v1 envelope is refused"), "{refused}");
        }
    }
}

/// The bytes an envelope of `version` binds for `field` of the fixture's
/// row, written out by hand: the format the releases sealed under, not what
/// this release's own functions build.
fn bound_bytes(version: &str, field: &[u8]) -> Vec<u8> {
    let mut aad = b"gmail\x1f".to_vec();
    aad.extend_from_slice(&[1; 16]); // the tenant
    aad.push(0x1f);
    aad.extend_from_slice(&[2; 16]); // the user
    aad.push(0x1f);
    aad.extend_from_slice(field);
    if version == "v1" {
        return aad;
    }
    aad.push(0x1f);
    aad.extend_from_slice(&[0, 0, 0, 2]);
    aad.extend_from_slice(version.as_bytes());
    aad.extend_from_slice(&[0, 0, 0, 6]);
    aad.extend_from_slice(b"Bearer");
    aad.extend_from_slice(&[0, 0, 0, 1]); // one scope
    aad.extend_from_slice(&[0, 0, 0, 10]);
    aad.extend_from_slice(b"gmail.send");
    if version == "v2" {
        return aad;
    }
    aad.extend_from_slice(&[0, 0, 0, 8]);
    aad.extend_from_slice(&1_893_456_000_i64.to_be_bytes()); // 2030-01-01T00:00:00Z
    if version == "v3" {
        return aad;
    }
    aad.push(1); // granted through a registration
    aad.extend_from_slice(&[0, 0, 0, 5]);
    aad.extend_from_slice(b"gmail");
    aad.extend_from_slice(&[0, 0, 0, 18]);
    aad.extend_from_slice(b"gmail-registration");
    aad
}

/// A row an earlier release sealed opens under the bytes that release bound.
/// Sealing a fixture with the function that also opens it would hide a
/// change to those bytes, which makes every stored row unreadable.
#[tokio::test]
async fn a_row_of_every_version_opens_under_the_bytes_its_release_bound() {
    let key = CurrentKey {
        key_id: Arc::from("k2"),
        key: Arc::new(EncryptionKey::from_bytes(test_key(2))),
    };
    for version in ["v1", "v2", "v3", "v4"] {
        let sealed = |field: &[u8], text: &str| {
            let aad = bound_bytes(version, field);
            let envelope = encrypt_envelope(&key, &axess_rng::SystemRng, text, &aad).unwrap();
            ZeroizedString::from(envelope.replacen("v4.", &format!("{version}."), 1))
        };
        let store = store_holding(StoredDelegation {
            access_token: sealed(FIELD_ACCESS, "at-plaintext"),
            refresh_token: Some(sealed(FIELD_REFRESH, "rt-plaintext")),
            ..credential()
        })
        .await
        .with_legacy_envelopes(LegacyBlobs::Accept)
        .without_reseal_on_load();

        let opened = store.load(&tenant(), &user(), "gmail").await;
        assert!(opened.is_ok(), "{version}: {opened:?}");
        let opened = opened.unwrap().expect("present");
        assert_eq!(&*opened.access_token, "at-plaintext", "{version}");
        assert_eq!(
            opened.refresh_token.as_deref(),
            Some("rt-plaintext"),
            "{version}"
        );
    }
}

/// A read writes only when the row is due a re-seal. A row in the current
/// format under the current key is left byte for byte as it is, so reads do
/// not spend the key's nonce budget; a `v3` row is sealed again even though
/// its key is the current one.
#[tokio::test]
async fn a_read_leaves_a_current_row_alone_and_reseals_an_older_format() {
    let cred = credential();
    let current = StoredDelegation {
        access_token: current_field("k2", 2, FIELD_ACCESS, "at-plaintext", cred.expires_at),
        refresh_token: Some(current_field(
            "k2",
            2,
            FIELD_REFRESH,
            "rt-plaintext",
            cred.expires_at,
        )),
        ..cred.clone()
    };
    let store = store_holding(current.clone()).await;
    store.load(&tenant(), &user(), "gmail").await.unwrap();
    assert!(
        raw(store.inner()).await.same_as(&current),
        "a read rewrote a row that was not due"
    );
    assert_eq!(store.seals(), 0, "a read sealed a row that was not due");

    let key = CurrentKey {
        key_id: Arc::from("k2"),
        key: Arc::new(EncryptionKey::from_bytes(test_key(2))),
    };
    let v3 = |field: &[u8], text: &str| {
        let aad = build_aad_v3(
            "gmail",
            &tenant(),
            &user(),
            field,
            &cred.scopes,
            &cred.token_type,
            cred.expires_at,
        );
        let envelope = encrypt_envelope(&key, &axess_rng::SystemRng, text, &aad).unwrap();
        ZeroizedString::from(envelope.replacen("v4.", "v3.", 1))
    };
    let store = store_holding(StoredDelegation {
        access_token: v3(FIELD_ACCESS, "at-plaintext"),
        refresh_token: Some(v3(FIELD_REFRESH, "rt-plaintext")),
        ..cred.clone()
    })
    .await;
    store.load(&tenant(), &user(), "gmail").await.unwrap();
    assert!((*raw(store.inner()).await.access_token).starts_with("v4.k2."));
    assert_eq!(store.seals(), 2, "access and refresh");
}

/// Before each of its first swaps, plays another instance whose read re-sealed
/// the row: the rows are taken from the last.
struct ResealedBeforeSwap {
    inner: MemoryDelegatedCredentialStore,
    resealed: Mutex<Vec<StoredDelegation>>,
}

impl DelegatedCredentialStore for ResealedBeforeSwap {
    async fn load(
        &self,
        t: &TenantId,
        u: &UserId,
        p: &str,
    ) -> Result<Option<StoredDelegation>, String> {
        self.inner.load(t, u, p).await
    }
    async fn save(&self, t: &TenantId, u: &UserId, c: StoredDelegation) -> Result<(), String> {
        self.inner.save(t, u, c).await
    }
    async fn save_if_unchanged(
        &self,
        t: &TenantId,
        u: &UserId,
        expected: &StoredDelegation,
        replacement: StoredDelegation,
    ) -> Result<CredentialSwap, String> {
        let resealed = self.resealed.lock().unwrap().pop();
        if let Some(row) = resealed {
            self.inner.save(t, u, row).await?;
        }
        self.inner
            .save_if_unchanged(t, u, expected, replacement)
            .await
    }
    async fn revoke(&self, t: &TenantId, u: &UserId, p: &str) -> Result<(), String> {
        self.inner.revoke(t, u, p).await
    }
}

/// A re-seal changes the sealed bytes and not the credential. A swap that
/// meets one still saves: the caller holds the only copy of a refresh token
/// the IdP has just rotated, and a refusal would lose it.
#[tokio::test]
async fn a_swap_saves_over_a_row_another_instance_only_resealed() {
    swap_beside_loads(1).await;
}

/// While a change of key is rolled out, the loads of two instances seal one row
/// in turn, each under its own key.
#[tokio::test]
async fn a_swap_saves_over_a_row_that_is_resealed_again_and_again() {
    swap_beside_loads(8).await;
}

async fn swap_beside_loads(loads: usize) {
    let expires_at = credential().expires_at;
    let resealed = || StoredDelegation {
        access_token: current_field("k2", 2, FIELD_ACCESS, "at-plaintext", expires_at),
        refresh_token: Some(current_field(
            "k2",
            2,
            FIELD_REFRESH,
            "rt-plaintext",
            expires_at,
        )),
        ..credential()
    };
    let inner = MemoryDelegatedCredentialStore::new();
    inner
        .save(&tenant(), &user(), retired_key_row())
        .await
        .unwrap();
    let racing = ResealedBeforeSwap {
        inner,
        resealed: Mutex::new((0..loads).map(|_| resealed()).collect()),
    };
    // This instance has not switched yet: `k1` is still its current key.
    let not_switched = MemoryKeyProvider::new("k1", test_key(1))
        .unwrap()
        .with_historical("k2", test_key(2))
        .unwrap();
    let store = EncryptedDelegatedCredentialStore::new(racing, not_switched);
    let rotated = StoredDelegation {
        access_token: ZeroizedString::from("at-rotated"),
        refresh_token: Some(ZeroizedString::from("rt-rotated")),
        ..credential()
    };

    let swap = store
        .save_if_unchanged(&tenant(), &user(), &credential(), rotated)
        .await
        .unwrap();

    assert_eq!(swap, CredentialSwap::Saved, "only the seal had changed");
    let held = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.refresh_token.as_deref(), Some("rt-rotated"));
}

/// A store that keeps scopes as a set: every other load returns them in the
/// opposite order.
struct UnorderedScopes {
    inner: MemoryDelegatedCredentialStore,
    turned: std::sync::atomic::AtomicBool,
}

impl DelegatedCredentialStore for UnorderedScopes {
    async fn load(
        &self,
        t: &TenantId,
        u: &UserId,
        p: &str,
    ) -> Result<Option<StoredDelegation>, String> {
        let mut read = self.inner.load(t, u, p).await?;
        if self.turned.fetch_xor(true, Ordering::Relaxed)
            && let Some(row) = &mut read
        {
            row.scopes.reverse();
        }
        Ok(read)
    }
    async fn save(&self, t: &TenantId, u: &UserId, c: StoredDelegation) -> Result<(), String> {
        self.inner.save(t, u, c).await
    }
    async fn save_if_unchanged(
        &self,
        t: &TenantId,
        u: &UserId,
        expected: &StoredDelegation,
        replacement: StoredDelegation,
    ) -> Result<CredentialSwap, String> {
        self.inner
            .save_if_unchanged(t, u, expected, replacement)
            .await
    }
    async fn revoke(&self, t: &TenantId, u: &UserId, p: &str) -> Result<(), String> {
        self.inner.revoke(t, u, p).await
    }
}

/// Scopes are a set. A row whose scopes come back in another order is the
/// row the caller read, so its refresh is saved.
#[tokio::test]
async fn a_swap_saves_when_the_store_returns_the_scopes_in_another_order() {
    let inner = UnorderedScopes {
        inner: MemoryDelegatedCredentialStore::new(),
        turned: std::sync::atomic::AtomicBool::new(false),
    };
    let store = EncryptedDelegatedCredentialStore::new(inner, keys());
    let two_scopes = StoredDelegation {
        scopes: vec!["gmail.read".to_string(), "gmail.send".to_string()],
        ..credential()
    };
    store
        .save(&tenant(), &user(), two_scopes.clone())
        .await
        .unwrap();
    let read = store
        .load(&tenant(), &user(), "gmail")
        .await
        .unwrap()
        .unwrap();
    let rotated = StoredDelegation {
        refresh_token: Some(ZeroizedString::from("rt-rotated")),
        ..two_scopes
    };

    let swap = store
        .save_if_unchanged(&tenant(), &user(), &read, rotated)
        .await
        .unwrap();

    assert_eq!(swap, CredentialSwap::Saved);
}
