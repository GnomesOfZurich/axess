//! Encrypting OTP secrets at rest.
//!
//! A TOTP or HOTP secret is a shared key: whoever reads the row can mint
//! every code the user will ever need. [`FactorSecretCipher`] seals it with
//! AES-256-GCM before the store sees it, binding the ciphertext to the tenant,
//! user and factor it belongs to, so a sealed secret copied onto another
//! user's row is refused rather than accepted.
//!
//! The cipher is built from 32-byte keys the application supplies, with an
//! optional previous key for rotation (the same shape as
#![cfg_attr(
    any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey",
        feature = "delegated-stored-encrypted"
    ),
    doc = "[`SessionCrypto`](crate::session::SessionCrypto)),"
)]
#![cfg_attr(
    not(any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey",
        feature = "delegated-stored-encrypted"
    )),
    doc = "`SessionCrypto`),"
)]
//! and handed to the
//! service with
//! [`with_factor_secret_cipher`](crate::authn::service::AuthnServiceBuilder::with_factor_secret_cipher).
//! The service then opens a sealed secret to verify a code and keeps it
//! sealed when it writes the row back.
//!
//! # Moving existing rows
//!
//! A row written before the cipher existed holds a plain secret. Whether it is
//! still read is the [`LegacyBlobs`] policy given to
//! [`with_plain_secrets`](FactorSecretCipher::with_plain_secrets): the default,
//! [`Reject`](LegacyBlobs::Reject), refuses it; [`AcceptUntil`](LegacyBlobs::AcceptUntil)
//! reads it until an instant on the cipher's clock. A plain secret that is
//! read and verifies is sealed and saved in the same login, so the move costs
//! one login per user inside the window. A secret sealed under the previous
//! key is re-sealed under the current one the same way.
//!
//! A tenant OAuth credential sealed by 0.15 to 0.19 is bound to its issuer and
//! client id only. The directory moves every such credential to the current
//! binding when it starts
#![cfg_attr(
    feature = "oauth",
    doc = "([`StoredTenantOAuthProviders::started`](crate::federation::oauth_tenant::StoredTenantOAuthProviders::started)),"
)]
#![cfg_attr(
    not(feature = "oauth"),
    doc = "(`StoredTenantOAuthProviders::started`),"
)]
//! and at use the policy given to
//! [`with_earlier_tenant_binding`](FactorSecretCipher::with_earlier_tenant_binding)
//! decides: the default, [`Reject`](LegacyBlobs::Reject), refuses one;
//! [`Accept`](LegacyBlobs::Accept), for a rolling upgrade in which 0.19.0
//! nodes still write, reads it and the directory re-seals it on first use;
//! [`AcceptUntil`](LegacyBlobs::AcceptUntil) sets a cutoff.
//!
//! # Nonces
//!
//! Each seal draws a random 96-bit nonce. A secret is sealed once at
//! enrolment and once per move, not once per login, so the count stays far
//! below the NIST SP 800-38D random-nonce bound for any realistic user base.

use crate::authn::factor::{FactorConfig, FactorKind, FederatedProvider};
use crate::authn::types::AuthnScope;
use crate::session::legacy_blobs::LegacyBlobs;
use crate::session::weak_key::{WeakKeyError, is_constant_key};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use axess_clock::{Clock, SystemClock};
use axess_factors::{FactorSecret, SealedFactorSecret, ZeroizedString};
use axess_rng::{SecureRng, SystemRng};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

const NONCE_LEN: usize = 12;

/// Append `bytes` preceded by its length.
fn put(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&crate::length_prefix::length_prefix(bytes.len()));
    buf.extend_from_slice(bytes);
}

/// A 32-byte AES key, held in a buffer that is zeroed when it is dropped.
struct Key(Zeroizing<[u8; 32]>);

impl Key {
    /// Reads the key through a reference: the only copy this makes is the
    /// one in the key's own buffer.
    fn new(key: &[u8; 32]) -> Self {
        Self(Zeroizing::new(*key))
    }
}

const AAD_LABEL: &[u8] = b"axess.factor-secret.v2";
/// The label of the binding before the factor kind carried its variant and a
/// row could carry extra context. Secrets sealed under it are still opened.
const AAD_LABEL_V1: &[u8] = b"axess.factor-secret.v1";

/// Why a secret could not be sealed or opened.
///
/// The text never contains key material or the secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FactorSecretError {
    /// The secret is sealed and the service has no cipher to open it.
    #[error(
        "the factor secret is sealed but no FactorSecretCipher is configured \
         (AuthnServiceBuilder::with_factor_secret_cipher)"
    )]
    NoCipher,
    /// The secret is plain, a cipher is configured, and the legacy policy no
    /// longer reads plain secrets.
    #[error(
        "the factor secret is stored in plain text and the cipher no longer reads plain secrets \
         (FactorSecretCipher::with_plain_secrets)"
    )]
    PlainRefused,
    /// A one-time-code secret would be stored in plain text: the service has
    /// no cipher and the builder was not told plain text is intended.
    #[error(
        "the factor secret would be stored in plain text: configure \
         AuthnServiceBuilder::with_factor_secret_cipher, or call \
         allow_plaintext_factor_secrets for development and tests"
    )]
    PlaintextNotAllowed,
    /// The sealed secret names a key this cipher does not hold.
    #[error("the factor secret was sealed under a key this cipher does not hold")]
    UnknownKey,
    /// Authentication failed: wrong key, a different row, or a damaged blob.
    #[error("the factor secret did not authenticate for this tenant, user and factor")]
    Open,
    /// The secret could not be encrypted.
    #[error("the factor secret could not be sealed")]
    Seal,
}

/// What a sealed secret is bound to: the scope it is stored at and the factor.
///
/// A secret sealed for one binding does not open under another, so a row
/// copied between users, tenants or factors fails to authenticate.
#[derive(Debug, Clone, Copy)]
pub struct FactorSecretBinding<'a> {
    scope: &'a AuthnScope,
    kind: &'a FactorKind,
    context: &'a [&'a str],
}

impl<'a> FactorSecretBinding<'a> {
    /// Bind to the row at `scope` holding the `kind` factor.
    pub fn new(scope: &'a AuthnScope, kind: &'a FactorKind) -> Self {
        Self {
            scope,
            kind,
            context: &[],
        }
    }

    /// Also bind the values the secret is only valid with (an issuer and a
    /// client id, say), so a row that moves them no longer opens.
    pub fn with_context(mut self, context: &'a [&'a str]) -> Self {
        self.context = context;
        self
    }

    /// The additional authenticated data: the label, then the tenant id, the
    /// user id (empty above user scope), the factor kind with its variant and
    /// the number of context values and each of them, each preceded by its
    /// length so no two bindings share one byte string.
    fn aad(&self) -> Vec<u8> {
        let columns = self.scope.as_columns();
        let tenant = columns.tenant_id.to_string();
        let user = columns
            .user_id
            .map(|user_id| user_id.to_string())
            .unwrap_or_default();
        let kind = match self.kind {
            FactorKind::Federated(FederatedProvider::Custom(name)) => {
                format!("federated-custom:{name}")
            }
            FactorKind::Federated(provider) => format!("federated:{}", provider.as_str()),
            other => format!("factor:{}", other.as_str()),
        };
        let mut aad = Vec::with_capacity(AAD_LABEL.len() + 64);
        aad.extend_from_slice(AAD_LABEL);
        for part in [tenant.as_str(), user.as_str(), kind.as_str()] {
            put(&mut aad, part.as_bytes());
        }
        aad.extend_from_slice(&crate::length_prefix::length_prefix(self.context.len()));
        for part in self.context {
            put(&mut aad, part.as_bytes());
        }
        aad
    }

    /// The binding as the first release wrote it: no variant on the kind and
    /// no context. Only read, to open what that release sealed.
    fn aad_v1(&self) -> Vec<u8> {
        let columns = self.scope.as_columns();
        let tenant = columns.tenant_id.to_string();
        let user = columns
            .user_id
            .map(|user_id| user_id.to_string())
            .unwrap_or_default();
        let mut aad = Vec::with_capacity(AAD_LABEL_V1.len() + 64);
        aad.extend_from_slice(AAD_LABEL_V1);
        for part in [tenant.as_str(), user.as_str(), self.kind.as_str()] {
            put(&mut aad, part.as_bytes());
        }
        aad
    }
}

/// A secret opened by [`FactorSecretCipher::open`].
pub struct OpenedSecret {
    /// The secret text.
    pub secret: ZeroizedString,
    /// True when it was sealed under the previous key or under the first
    /// release's binding, so the caller should seal it again under the
    /// current key and binding.
    pub rotated: bool,
}

/// Seals and opens OTP secrets. See the module documentation.
#[derive(Clone)]
pub struct FactorSecretCipher {
    current: Arc<Key>,
    current_id: String,
    previous: Option<(Arc<Key>, String)>,
    rng: Arc<dyn SecureRng>,
    clock: Arc<dyn Clock>,
    plain: LegacyBlobs,
    first_binding: LegacyBlobs,
    earlier_tenant_binding: LegacyBlobs,
}

impl FactorSecretCipher {
    /// A cipher sealing under `key`.
    ///
    /// The key is copied into a buffer that is zeroed on drop, and the copy
    /// handed to this call is zeroed before it returns. The caller's own
    /// copy is the caller's to wipe.
    ///
    /// # Panics
    ///
    /// On a key that is a single repeated byte. Use
    /// [`try_new`](Self::try_new) to handle the refusal.
    #[track_caller]
    pub fn new(mut key: [u8; 32]) -> Self {
        crate::session::weak_key::refuse_constant_key("factor secret encryption key", &key);
        let cipher = Self::new_unchecked_inner(&key);
        key.zeroize();
        cipher
    }

    /// [`new`](Self::new) without the constant-key check, for tests that use
    /// a placeholder key.
    #[cfg(any(test, feature = "testing"))]
    pub fn new_unchecked(mut key: [u8; 32]) -> Self {
        let cipher = Self::new_unchecked_inner(&key);
        key.zeroize();
        cipher
    }

    fn new_unchecked_inner(key: &[u8; 32]) -> Self {
        let current_id = key_id(key);
        Self {
            current: Arc::new(Key::new(key)),
            current_id,
            previous: None,
            rng: Arc::new(SystemRng),
            clock: Arc::new(SystemClock),
            plain: LegacyBlobs::default(),
            first_binding: LegacyBlobs::Reject,
            earlier_tenant_binding: LegacyBlobs::Reject,
        }
    }

    /// Like [`new`](Self::new), refusing a key that is a single repeated byte.
    ///
    /// # Errors
    ///
    /// [`WeakKeyError`] for such a key.
    pub fn try_new(mut key: [u8; 32]) -> Result<Self, WeakKeyError> {
        if is_constant_key(&key) {
            return Err(WeakKeyError);
        }
        let cipher = Self::new_unchecked_inner(&key);
        key.zeroize();
        Ok(cipher)
    }

    /// Keep secrets sealed under `key` readable, for a key rotation. They are
    /// sealed again under the current key the next time they verify.
    ///
    /// # Panics
    ///
    /// On a previous key that is a single repeated byte, or that equals the
    /// current key.
    #[track_caller]
    pub fn with_previous_key(mut self, mut key: [u8; 32]) -> Self {
        crate::session::weak_key::refuse_constant_key(
            "previous factor secret encryption key",
            &key,
        );
        let id = key_id(&key);
        assert!(
            id != self.current_id,
            "previous factor secret key equals the current key; the rotation protects nothing"
        );
        self.previous = Some((Arc::new(Key::new(&key)), id));
        key.zeroize();
        self
    }

    /// Whether a secret still stored in plain text is read, and until when.
    /// Default [`LegacyBlobs::Reject`]; use [`LegacyBlobs::AcceptUntil`] for
    /// the window in which existing rows are moved.
    pub fn with_plain_secrets(mut self, policy: LegacyBlobs) -> Self {
        self.plain = policy;
        self
    }

    /// Whether a secret sealed under the first release's binding (the factor
    /// kind without its variant, no context) is still opened, and until when.
    ///
    /// The default is [`LegacyBlobs::Reject`]. That binding names a custom
    /// provider like the factor of the same name, so reading it is not free.
    /// A deployment upgraded from 0.14 that still holds such rows sets
    /// [`LegacyBlobs::AcceptUntil`] with a cutoff for the window in which they
    /// move: a row that opens this way is re-sealed in the current binding on
    /// the login that opens it (a tenant OAuth record on first use). Without
    /// that, those users cannot open their secret.
    pub fn with_first_binding(mut self, policy: LegacyBlobs) -> Self {
        self.first_binding = policy;
        self
    }

    /// Whether a tenant OAuth credential sealed under the binding of 0.15 to
    /// 0.19 (the issuer and client id as its only context, not the redirect
    /// URL, scopes, DPoP mode, credential kind and signer spec bound since)
    /// is still opened, and until when.
    ///
    /// The default is [`LegacyBlobs::Reject`]: such a credential is refused
    /// as [`FactorSecretError::Open`] at use.
    #[cfg_attr(
        feature = "oauth",
        doc = "[`StoredTenantOAuthProviders::started`](crate::federation::oauth_tenant::StoredTenantOAuthProviders::started)"
    )]
    #[cfg_attr(not(feature = "oauth"), doc = "`StoredTenantOAuthProviders::started`")]
    /// moves every stored one to the current binding when the directory
    /// starts, reading the earlier binding whatever this policy says, so
    /// after the pass none is left to refuse. [`LegacyBlobs::Accept`] is the
    /// named opt-in for a rolling upgrade in which 0.19.0 nodes still write
    /// records: those open, are reported as due a re-seal and are written
    /// back under every field on first use. [`LegacyBlobs::AcceptUntil`]
    /// bounds that window with a cutoff.
    pub fn with_earlier_tenant_binding(mut self, policy: LegacyBlobs) -> Self {
        self.earlier_tenant_binding = policy;
        self
    }

    /// The clock [`LegacyBlobs::AcceptUntil`] is checked against.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The RNG nonces are drawn from (tests inject a seeded one).
    pub fn with_rng(mut self, rng: Arc<dyn SecureRng>) -> Self {
        self.rng = rng;
        self
    }

    /// True while a plain secret may still be read.
    pub fn plain_secrets_readable(&self) -> bool {
        match self.plain {
            LegacyBlobs::Reject => false,
            LegacyBlobs::AcceptUntil(until) => self.clock.now() < until,
            LegacyBlobs::Accept => true,
        }
    }

    /// True while a secret in the first release's binding may still be read.
    pub fn first_binding_readable(&self) -> bool {
        match self.first_binding {
            LegacyBlobs::Reject => false,
            LegacyBlobs::AcceptUntil(until) => self.clock.now() < until,
            LegacyBlobs::Accept => true,
        }
    }

    /// True while a tenant OAuth credential sealed under the earlier binding
    /// (the issuer and client id only) may still be read; see
    /// [`with_earlier_tenant_binding`](Self::with_earlier_tenant_binding).
    pub fn earlier_tenant_binding_readable(&self) -> bool {
        match self.earlier_tenant_binding {
            LegacyBlobs::Reject => false,
            LegacyBlobs::AcceptUntil(until) => self.clock.now() < until,
            LegacyBlobs::Accept => true,
        }
    }

    /// Whether `sealed` is at rest under the current key.
    pub fn is_current(&self, sealed: &SealedFactorSecret) -> bool {
        sealed.key_id == self.current_id
    }

    /// Seal `secret` for the row `binding` names.
    ///
    /// # Errors
    ///
    /// [`FactorSecretError::Seal`] if encryption fails.
    pub fn seal(
        &self,
        secret: &str,
        binding: FactorSecretBinding<'_>,
    ) -> Result<SealedFactorSecret, FactorSecretError> {
        let cipher =
            Aes256Gcm::new_from_slice(&self.current.0[..]).map_err(|_| FactorSecretError::Seal)?;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        self.rng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::try_from(&nonce_bytes[..]).map_err(|_| FactorSecretError::Seal)?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: secret.as_bytes(),
                    aad: &binding.aad(),
                },
            )
            .map_err(|_| FactorSecretError::Seal)?;
        Ok(SealedFactorSecret {
            key_id: self.current_id.clone(),
            nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        })
    }

    /// Open `sealed` for the row `binding` names.
    ///
    /// # Errors
    ///
    /// [`FactorSecretError::UnknownKey`] when the key id is neither the
    /// current nor the previous key, and [`FactorSecretError::Open`] when the
    /// blob does not authenticate for this binding.
    pub fn open(
        &self,
        sealed: &SealedFactorSecret,
        binding: FactorSecretBinding<'_>,
    ) -> Result<OpenedSecret, FactorSecretError> {
        let (key, rotated) = if sealed.key_id == self.current_id {
            (&self.current, false)
        } else {
            match &self.previous {
                Some((key, id)) if *id == sealed.key_id => (key, true),
                _ => return Err(FactorSecretError::UnknownKey),
            }
        };
        let nonce_bytes = URL_SAFE_NO_PAD
            .decode(&sealed.nonce)
            .map_err(|_| FactorSecretError::Open)?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&sealed.ciphertext)
            .map_err(|_| FactorSecretError::Open)?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(FactorSecretError::Open);
        }
        // Every ciphertext ends in a tag, an empty secret's included. One
        // shorter was never sealed: it is refused, and logged as the damaged
        // row it is, before any key or binding is tried.
        if ciphertext.len() < crate::aead::TAG_LEN {
            tracing::warn!(
                key_id = %sealed.key_id,
                "refusing a sealed factor secret too short to have been sealed"
            );
            return Err(FactorSecretError::Open);
        }
        let nonce = Nonce::try_from(&nonce_bytes[..]).map_err(|_| FactorSecretError::Open)?;
        let cipher = Aes256Gcm::new_from_slice(&key.0[..]).map_err(|_| FactorSecretError::Open)?;
        let attempt = |aad: Vec<u8>| {
            cipher.decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
        };
        // What the first release sealed opens under its own binding, and is
        // reported as due a re-seal like a secret under the previous key.
        let (plaintext, rotated) = match attempt(binding.aad()) {
            Ok(plaintext) => (plaintext, rotated),
            Err(_) if self.first_binding_readable() => (
                attempt(binding.aad_v1()).map_err(|_| FactorSecretError::Open)?,
                true,
            ),
            Err(_) => return Err(FactorSecretError::Open),
        };
        let text = String::from_utf8(plaintext).map_err(|_| FactorSecretError::Open)?;
        Ok(OpenedSecret {
            secret: ZeroizedString::new(text),
            rotated,
        })
    }

    /// Seal the OTP secret inside `config` for the row at `scope`, leaving any
    /// other factor and an already sealed secret untouched. Use it at
    /// enrolment, and in a migration that seals existing rows ahead of the
    /// window.
    ///
    /// # Errors
    ///
    /// [`FactorSecretError::Seal`] if encryption fails.
    pub fn seal_config(
        &self,
        config: FactorConfig,
        scope: &AuthnScope,
    ) -> Result<FactorConfig, FactorSecretError> {
        match config {
            FactorConfig::Totp(mut cfg) => {
                self.seal_in_place(&mut cfg.secret, scope, &FactorKind::Totp)?;
                Ok(FactorConfig::Totp(cfg))
            }
            FactorConfig::Hotp(mut cfg) => {
                self.seal_in_place(&mut cfg.secret, scope, &FactorKind::Hotp)?;
                Ok(FactorConfig::Hotp(cfg))
            }
            other => Ok(other),
        }
    }

    fn seal_in_place(
        &self,
        secret: &mut FactorSecret,
        scope: &AuthnScope,
        kind: &FactorKind,
    ) -> Result<(), FactorSecretError> {
        if let FactorSecret::Plain(text) = secret {
            let sealed = self.seal(text, FactorSecretBinding::new(scope, kind))?;
            *secret = FactorSecret::Sealed(sealed);
        }
        Ok(())
    }
}

impl std::fmt::Debug for FactorSecretCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactorSecretCipher")
            .field("current_key_id", &self.current_id)
            .field("has_previous_key", &self.previous.is_some())
            .field("plain", &self.plain)
            .field("first_binding", &self.first_binding)
            .field("earlier_tenant_binding", &self.earlier_tenant_binding)
            .finish()
    }
}

/// A short public fingerprint of a key: the first eight bytes of a labelled
/// SHA-256, hex encoded. It names the key without helping recover it.
fn key_id(key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"axess.factor-secret.key-id.v1");
    hasher.update(key);
    let digest = hasher.finalize();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests;
