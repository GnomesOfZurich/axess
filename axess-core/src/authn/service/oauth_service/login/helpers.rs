//! Free helpers shared across the OAuth/OIDC login ceremony submodules.
//!
//! Used only by the login module:
//!
//! - [`is_valid_pkce_verifier`]: validates a PKCE `code_verifier` per RFC 7636.
//! - [`compute_claim_lock`]: SHA-256 binding of (provider, subject, session key).
//! - [`encode_dpop_key`], [`decode_dpop_key`]: the spelling in the ceremony
//!   state of the DPoP key a login makes at begin and presents at finish.

use crate::session::extractor::AuthSession;

/// Validate a PKCE `code_verifier` against RFC 7636 §4.1.
///
/// > code-verifier = 43*128unreserved
/// > unreserved    = ALPHA / DIGIT / "-" / "." / "_" / "~"
///
/// Rejects any verifier outside the length window or containing a byte
/// not in the allowed alphabet. Called by `finish_oauth_login` against
/// the value stashed by `begin_oauth_login` before sending it to the AS.
pub(super) fn is_valid_pkce_verifier(verifier: &str) -> bool {
    axess_factors::pkce::is_valid_verifier(verifier)
}

/// Compute the claim-binding lock for an OAuth ceremony. The lock
/// is `SHA-256` over `provider`, `subject` and the session's key, each
/// behind its length as eight big-endian bytes, encoded
/// as URL-safe base64. It binds the IdP-attested identity to the session,
/// so a caller that bypasses `finish_oauth_login` and invokes
/// `complete_oauth_login` directly cannot satisfy the verification: the
/// session won't carry a matching lock. The lock is stored in the session
/// and compared server-side, so what keeps it from being forged is that
/// only the server writes the session, not the secrecy of its input; the
/// key names the session as uniquely as its id does.
pub(super) async fn compute_claim_lock(
    provider: &str,
    subject: &str,
    session: &AuthSession,
) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    let key = session.session_key().await;
    let mut hasher = Sha256::new();
    // Each field behind its length, so where one ends and the next begins
    // is part of what is hashed.
    for field in [provider.as_bytes(), subject.as_bytes(), key.as_bytes()] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

// ── Module-level tests ──────────────────────────────────────────────────────

#[cfg(test)]
mod pkce_verifier_tests {
    use super::is_valid_pkce_verifier;

    /// 43-char min, RFC 7636 §4.1 unreserved characters.
    #[test]
    fn accepts_43_char_unreserved() {
        let v = "a".repeat(43);
        assert!(is_valid_pkce_verifier(&v));
    }

    /// 128-char max.
    #[test]
    fn accepts_128_char_unreserved() {
        let v = "Z".repeat(128);
        assert!(is_valid_pkce_verifier(&v));
    }

    /// 42-char rejected.
    #[test]
    fn rejects_42_char() {
        let v = "a".repeat(42);
        assert!(!is_valid_pkce_verifier(&v));
    }

    /// 129-char rejected.
    #[test]
    fn rejects_129_char() {
        let v = "a".repeat(129);
        assert!(!is_valid_pkce_verifier(&v));
    }

    /// All four punctuation members of `unreserved` accepted.
    #[test]
    fn accepts_all_unreserved_punctuation() {
        let body = "abcdefghij0123456789-._~ABCDEFGHIJKLMNOPQR";
        // 42 chars + one more to reach 43.
        let v = format!("{body}x");
        assert_eq!(v.len(), 43);
        assert!(is_valid_pkce_verifier(&v));
    }

    /// Reject `+` (which IS a base64 character but NOT in the
    /// PKCE `unreserved` set; common bug from copy-pasting a
    /// base64 verifier from an unrelated implementation).
    #[test]
    fn rejects_plus_character() {
        let mut v = "a".repeat(42);
        v.push('+');
        assert_eq!(v.len(), 43);
        assert!(!is_valid_pkce_verifier(&v));
    }

    /// Reject space (separator-style typo).
    #[test]
    fn rejects_space() {
        let mut v = "a".repeat(42);
        v.push(' ');
        assert!(!is_valid_pkce_verifier(&v));
    }

    /// Reject a multi-byte UTF-8 character (length-in-bytes vs
    /// length-in-chars confusion).
    #[test]
    fn rejects_non_ascii() {
        let mut v = "a".repeat(40);
        v.push('é');
        v.push_str("xx");
        assert!(!is_valid_pkce_verifier(&v));
    }
}

/// The ceremony-state spelling of a DPoP key: the URL-safe base64 of its
/// tagged bytes ([`DpopKey::to_bytes`](axess_factors::oauth::DpopKey::to_bytes),
/// which name its curve), from which [`decode_dpop_key`] restores the same
/// key.
pub(super) fn encode_dpop_key(key: &axess_factors::oauth::DpopKey) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.to_bytes().as_slice())
}

/// The key [`encode_dpop_key`] spelled.
///
/// A ceremony begun by 0.20 stashed the bare 32-byte seed of a P-256 key,
/// which is refused as
/// [`Untagged`](axess_factors::oauth::StoredDpopKeyError::Untagged) and not
/// carried over: a ceremony lives for minutes, and its user begins the login
/// again. Anything else is
/// [`Malformed`](axess_factors::oauth::StoredDpopKeyError::Malformed). The
/// bytes are decoded into a zeroizing stack buffer, so no unwiped copy of the
/// key is left behind here.
pub(super) fn decode_dpop_key(
    encoded: &str,
) -> Result<axess_factors::oauth::DpopKey, axess_factors::oauth::StoredDpopKeyError> {
    use axess_factors::oauth::{DpopKey, StoredDpopKeyError};
    use base64::Engine as _;
    // Room for a tagged P-384 key, the longest form (49 bytes), with the
    // slack the decoder's length estimate asks for; anything longer fails to
    // decode and is refused.
    let mut buf = zeroize::Zeroizing::new([0u8; 52]);
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode_slice(encoded, &mut *buf)
        .ok()
        .and_then(|len| buf.get(..len))
        .ok_or(StoredDpopKeyError::Malformed)?;
    DpopKey::from_bytes(bytes)
}

#[cfg(test)]
mod dpop_key_tests {
    use super::{decode_dpop_key, encode_dpop_key};
    use axess_factors::oauth::{DpopAlgorithm, DpopKey, StoredDpopKeyError};
    use base64::Engine as _;

    fn thumbprint(key: &DpopKey) -> String {
        key.thumbprint().expect("a thumbprint")
    }

    #[test]
    fn a_key_of_either_curve_round_trips_through_its_spelling() {
        let rng = axess_rng::testing::MockRng::new(7);
        for algorithm in [DpopAlgorithm::Es256, DpopAlgorithm::Es384] {
            let key = DpopKey::generate_for(algorithm, &rng);
            let back = decode_dpop_key(&encode_dpop_key(&key)).expect("decodes");
            assert_eq!(back.algorithm(), algorithm);
            assert_eq!(thumbprint(&back), thumbprint(&key));
        }
    }

    /// A ceremony 0.20 began stashed the bare 32-byte P-256 seed, which 0.21
    /// restored as that key: it is refused, and the refusal says what it is.
    #[test]
    fn a_ceremony_state_written_by_0_20_is_refused_by_name() {
        let written = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]);
        assert_eq!(
            decode_dpop_key(&written).err(),
            Some(StoredDpopKeyError::Untagged)
        );
    }

    #[test]
    fn anything_but_a_tagged_key_is_refused() {
        let enc = |n: usize| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![7u8; n]);
        for n in [0, 31, 33, 49, 64, 200] {
            assert_eq!(
                decode_dpop_key(&enc(n)).err(),
                Some(StoredDpopKeyError::Malformed),
                "{n} bytes"
            );
        }
        assert_eq!(
            decode_dpop_key("not base64!").err(),
            Some(StoredDpopKeyError::Malformed)
        );
    }
}

#[cfg(test)]
mod claim_lock_tests {
    use super::compute_claim_lock;
    use crate::testing::test_session;

    /// The lock binds a provider, a subject and a session. Fields that
    /// differ only in where the boundary between them falls are different
    /// bindings: `("a:b", "c")` is not `("a", "b:c")`.
    #[tokio::test]
    async fn fields_that_differ_only_in_their_boundary_give_different_locks() {
        let session = test_session();
        let split_early = compute_claim_lock("a", "b:c", &session).await;
        let split_late = compute_claim_lock("a:b", "c", &session).await;
        assert_ne!(split_early, split_late);
    }

    #[tokio::test]
    async fn one_binding_gives_one_lock_and_a_session_changes_it() {
        let (one, other) = (test_session(), test_session());
        let first = compute_claim_lock("idp", "sub", &one).await;
        assert_eq!(first, compute_claim_lock("idp", "sub", &one).await);
        assert_ne!(first, compute_claim_lock("idp", "sub", &other).await);
    }

    /// The lock is bound to the session's key: it is the digest over the
    /// key's 32 bytes, it stays while nothing changes, and it moves when
    /// the session's key rotates.
    #[tokio::test]
    async fn the_lock_binds_the_sessions_key_and_moves_when_it_rotates() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let session = test_session();
        let first = compute_claim_lock("idp", "sub", &session).await;
        assert_eq!(
            first,
            compute_claim_lock("idp", "sub", &session).await,
            "nothing changed"
        );
        let key = session.session_key().await;
        let mut hasher = Sha256::new();
        for field in [&b"idp"[..], b"sub", key.as_bytes()] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        assert_eq!(first, URL_SAFE_NO_PAD.encode(hasher.finalize()));

        session.reset().await;
        assert_ne!(session.session_key().await, key);
        assert_ne!(
            first,
            compute_claim_lock("idp", "sub", &session).await,
            "a session whose key rotated holds another lock"
        );
    }
}
