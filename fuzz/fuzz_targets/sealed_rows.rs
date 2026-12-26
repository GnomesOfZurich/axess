// Fuzz the opening of what the stores hold sealed: a session's row, the
// bindings of a device, an OTP secret, a delegated credential and a blob an
// application sealed itself. Whoever can write a store chooses these bytes.
//
// Invariant: what was sealed for one row opens there as it went in, and
// nowhere else. With a byte changed, taken away or added, or read as the row
// of another session, device, user or label, it is refused. Bytes nobody
// sealed are refused.
//
// The input's first three bytes choose the change (what is changed, where
// and how); the rest is the plaintext, and the bytes nobody sealed.
#![no_main]

use std::sync::{Arc, LazyLock};

use axess_clock::Timestamp;
use axess_core::authn::factor::FactorKind;
use axess_core::authn::factor_secret::{FactorSecretBinding, FactorSecretCipher};
use axess_core::authn::ids::{TenantId, UserId};
use axess_core::authn::{AuthnScope, SealedFactorSecret, ZeroizedString};
use axess_core::delegated::stored::{
    DelegatedCredentialStore, EncryptedDelegatedCredentialStore, MemoryDelegatedCredentialStore,
    MemoryKeyProvider, StoredDelegation,
};
use axess_core::session::SessionCrypto;
use axess_core::session::data::{SESSION_DATA_VERSION, SessionData};
use axess_core::session::id::SessionKey;
use axess_core::testing::MockRng;
use axess_core::testing::stored_row_parsers::{SealedRows, read_earlier_bindings};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use libfuzzer_sys::fuzz_target;

const TENANT: &str = "7c1d2e3f-4a5b-4c6d-8e7f-90a1b2c3d4e5";
const DEVICE: &str = "5d0a9c1e-2b3f-4d6a-8c7b-e1f203142536";
const OTHER: &str = "0b4f0a52-6d1e-4c8a-9f43-1f3f2b6c7d81";

/// A key that is not one repeated byte, which a cipher refuses.
fn key(first: u8) -> [u8; 32] {
    std::array::from_fn(|at| first.wrapping_add(at as u8))
}

struct Fixture {
    rows: SealedRows,
    blobs: SessionCrypto,
    secrets: FactorSecretCipher,
    rt: tokio::runtime::Runtime,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| Fixture {
    rows: SealedRows::new(1),
    blobs: SessionCrypto::new(key(1)).with_rng(Arc::new(MockRng::new(2))),
    secrets: FactorSecretCipher::new(key(2)).with_rng(Arc::new(MockRng::new(3))),
    rt: tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime"),
});

/// The change the input asks for.
#[derive(Clone, Copy)]
struct Change {
    how: u8,
    at: u8,
    by: u8,
}

impl Change {
    /// `sealed` with one byte changed, taken away or added.
    fn of(self, sealed: &[u8]) -> Vec<u8> {
        let mut changed = sealed.to_vec();
        let at = usize::from(self.at) * sealed.len() / 256;
        match self.how % 4 {
            0 => {
                changed.truncate(at);
            }
            1 => changed.push(self.by),
            2 => {
                changed.remove(at);
                if changed == sealed {
                    changed.clear();
                }
            }
            _ => changed[at] ^= self.by.max(1),
        }
        changed
    }
}

fn session_row(fixture: &Fixture, change: Change, bytes: &[u8]) {
    let (here, there) = (
        SessionKey::from_bytes(key(5)),
        SessionKey::from_bytes(key(6)),
    );
    assert!(fixture.rows.open_session(&here, bytes).is_none());
    let Ok(data) = rmp_serde::from_slice::<SessionData>(bytes) else {
        return;
    };
    let Some(sealed) = fixture.rows.seal_session(&here, &data) else {
        return;
    };
    // Whatever version the session names, it is written in this release's
    // shape and so under this release's version.
    let data = SessionData {
        version: SESSION_DATA_VERSION,
        ..data
    };
    let written = |data: &SessionData| rmp_serde::to_vec_named(data).expect("a session encodes");
    let opened = fixture.rows.open_session(&here, &sealed);
    assert_eq!(opened.as_ref().map(written), Some(written(&data)));
    assert!(fixture.rows.open_session(&there, &sealed).is_none());
    assert!(
        fixture
            .rows
            .open_session(&here, &change.of(&sealed))
            .is_none()
    );
}

fn device_bindings(fixture: &Fixture, change: Change, bytes: &[u8]) {
    let rows = &fixture.rows;
    let unsealed = STANDARD.encode(bytes);
    // Nor is an empty column a device without bindings.
    assert_eq!(rows.open_bindings(TENANT, DEVICE, &unsealed), None);
    let Some((bindings, _)) = read_earlier_bindings(bytes) else {
        return;
    };
    let Some(sealed) = rows.seal_bindings(TENANT, DEVICE, &bindings) else {
        return;
    };
    let opened = rows.open_bindings(TENANT, DEVICE, &sealed);
    assert_eq!(opened.as_ref(), Some(&bindings));
    for (tenant, device) in [(TENANT, OTHER), (OTHER, DEVICE), (DEVICE, TENANT)] {
        assert!(rows.open_bindings(tenant, device, &sealed).is_none());
    }
    // Written again as a store writes it now, the bindings are the same.
    let plain = rmp_serde::to_vec_named(&bindings).expect("bindings encode");
    assert_eq!(read_earlier_bindings(&plain), Some((bindings, false)));
    let changed = change.of(&STANDARD.decode(&sealed).expect("a column is base64"));
    let changed = STANDARD.encode(changed);
    assert!(rows.open_bindings(TENANT, DEVICE, &changed).is_none());
}

fn application_blob(fixture: &Fixture, change: Change, bytes: &[u8]) {
    let crypto = &fixture.blobs;
    assert!(crypto.decrypt_with_aad(b"app.v1", bytes).is_err());
    let sealed = crypto.encrypt_with_aad(b"app.v1", bytes).expect("it seals");
    let opened = crypto.decrypt_with_aad(b"app.v1", &sealed);
    assert_eq!(opened.ok().as_deref(), Some(bytes));
    assert!(matches!(
        crypto.reseal_with_aad(b"app.v1", &sealed),
        Ok(None)
    ));
    assert!(crypto.decrypt_with_aad(b"app.v2", &sealed).is_err());
    let changed = change.of(&sealed);
    assert!(crypto.decrypt_with_aad(b"app.v1", &changed).is_err());
}

fn factor_secret(fixture: &Fixture, change: Change, text: &str) {
    let cipher = &fixture.secrets;
    let user = |user_id| AuthnScope::User {
        tenant_id: TenantId::from_bytes([1; 16]),
        user_id: UserId::from_bytes([user_id; 16]),
    };
    let (here, there) = (user(2), user(3));
    let (kind, other_kind) = (FactorKind::Totp, FactorKind::Hotp);
    let binding = FactorSecretBinding::new(&here, &kind);
    let sealed = cipher.seal(text, binding).expect("it seals");
    let opened = cipher.open(&sealed, binding).expect("it opens");
    assert_eq!(&*opened.secret, text);
    assert!(!opened.rotated);
    for binding in [
        FactorSecretBinding::new(&there, &kind),
        FactorSecretBinding::new(&here, &other_kind),
        binding.with_context(&["issuer"]),
    ] {
        assert!(cipher.open(&sealed, binding).is_err());
    }
    let changed = |part: &str| {
        let bytes = URL_SAFE_NO_PAD.decode(part).expect("a part is base64url");
        URL_SAFE_NO_PAD.encode(change.of(&bytes))
    };
    for other in [
        SealedFactorSecret {
            nonce: changed(&sealed.nonce),
            ..sealed.clone()
        },
        SealedFactorSecret {
            ciphertext: changed(&sealed.ciphertext),
            ..sealed.clone()
        },
        SealedFactorSecret {
            ciphertext: text.to_owned(),
            ..sealed.clone()
        },
        // Longer than the text, which may be the cipher's own key id.
        SealedFactorSecret {
            key_id: format!("{text}0"),
            ..sealed.clone()
        },
    ] {
        assert!(cipher.open(&other, binding).is_err(), "{other:?}");
    }
}

async fn delegated_credential(change: Change, text: &str) {
    let keys = MemoryKeyProvider::new("2026-01", key(3)).expect("the key is not constant");
    let store = EncryptedDelegatedCredentialStore::new(MemoryDelegatedCredentialStore::new(), keys)
        .with_rng(MockRng::new(4));
    let tenant = TenantId::from_bytes([1; 16]);
    let (here, there) = (UserId::from_bytes([2; 16]), UserId::from_bytes([3; 16]));
    let credential = StoredDelegation {
        provider: "mail".to_owned(),
        registration: None,
        access_token: ZeroizedString::from(text),
        refresh_token: Some(ZeroizedString::from(format!("r{text}"))),
        expires_at: Some(Timestamp::UNIX_EPOCH),
        scopes: vec![text.to_owned()],
        token_type: "Bearer".to_owned(),
    };
    let saved = store.save(&tenant, &here, credential.clone()).await;
    assert_eq!(saved, Ok(()));
    let loaded = store.load(&tenant, &here, "mail").await;
    let loaded = loaded.expect("it opens").expect("it was saved");
    assert_eq!(*loaded.access_token, *credential.access_token);
    assert_eq!(
        loaded.refresh_token.as_deref(),
        credential.refresh_token.as_deref()
    );
    assert_eq!(loaded.expires_at, credential.expires_at);
    assert_eq!(loaded.scopes, credential.scopes);

    let inner = store.inner();
    let row = inner.load(&tenant, &here, "mail").await;
    let row = row.expect("the store answers").expect("the row is there");
    let envelope = change.of(row.access_token.as_bytes());
    let mut others = vec![
        StoredDelegation {
            access_token: ZeroizedString::from(text),
            ..row.clone()
        },
        // Scopes are a set: one the credential does not have already.
        StoredDelegation {
            scopes: vec![text.to_owned(), format!("{text}.admin")],
            ..row.clone()
        },
        StoredDelegation {
            expires_at: None,
            ..row.clone()
        },
        // The refresh token's envelope as the access token's.
        StoredDelegation {
            access_token: row.refresh_token.clone().expect("it was saved with one"),
            ..row.clone()
        },
    ];
    if let Ok(envelope) = String::from_utf8(envelope) {
        others.push(StoredDelegation {
            access_token: ZeroizedString::from(envelope),
            ..row.clone()
        });
    }
    others.push(row);
    let last = others.len() - 1;
    for (at, other) in others.into_iter().enumerate() {
        // The untouched row is refused as another user's; every other one
        // as this user's.
        let user = if at == last { &there } else { &here };
        let planted = inner.save(&tenant, user, other.clone()).await;
        assert_eq!(planted, Ok(()));
        assert!(
            store.load(&tenant, user, "mail").await.is_err(),
            "{other:?} opens"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&[how, at, by], bytes)) = data.split_first_chunk::<3>() else {
        return;
    };
    let change = Change { how, at, by };
    let fixture = &*FIXTURE;
    session_row(fixture, change, bytes);
    device_bindings(fixture, change, bytes);
    application_blob(fixture, change, bytes);
    if let Ok(text) = std::str::from_utf8(bytes) {
        factor_secret(fixture, change, text);
        fixture.rt.block_on(delegated_credential(change, text));
    }
});
