//! What the middleware hands out: the token the handler sees at entry, the
//! replacement token after it ran, and the `Set-Cookie` value that carries one.

use super::*;

/// The token handed to the handler before it runs.
pub(super) struct EntryToken {
    /// A fresh token minted for this response, when the client has no usable one.
    pub(super) provisional_mint: Option<String>,
    /// The value the handler sees as its [`CsrfFormToken`](super::CsrfFormToken).
    pub(super) extension_token: String,
}

/// Decide which token the handler sees at request entry.
///
/// Handlers
/// that take `CsrfFormToken` (to embed
/// in an HTML form, say) need SOME value; give them either
/// the presented cookie or a fresh mint bound to the current
/// session key. A token can only be minted when a session key
/// is present to bind it to; without one we leave the client
/// tokenless rather than issue an unbound token.
///
/// A presented cookie that does not verify against the session's key
/// at entry (left over from before the key changed) is not handed
/// to the handler: embedding it would render a form whose first
/// submit is refused. It is treated as absent here, so the handler
/// sees a fresh token bound to the current key, and the same token
/// goes out as the replacement cookie. Validation of a
/// state-changing request is unchanged and has already run: `validated` says
/// that it did, and so that this cookie verified against this key.
pub(super) fn entry_token(
    config: &CsrfConfig,
    cookie_token: Option<&str>,
    session_key: Option<SessionKey>,
    validated: bool,
) -> EntryToken {
    // The CSRF step stands inside the sessions of its assembly, so a request
    // without the session is one a layer rebuilt without its extensions.
    if session_key.is_none() {
        tracing::error!(
            "csrf: no session on the request: it reached the CSRF step without the session the \
             assembly's sessions leave on every request, so a layer rebuilt it without its \
             extensions; handlers get an empty CsrfFormToken"
        );
    }
    // Only a cookie that verifies against the session's key is handed on. With
    // no session key there is nothing to verify it against, and the value is
    // the client's own.
    let usable_cookie = cookie_token.filter(|c| {
        !c.is_empty()
            && session_key.as_ref().is_some_and(|key| {
                validated || validate_token(c, key.as_bytes(), &config.signing_key)
            })
    });
    let provisional_mint = match (usable_cookie, session_key.as_ref()) {
        (Some(_), _) => None,
        (None, Some(key_at_entry)) => Some(mint_token(
            key_at_entry.as_bytes(),
            &config.signing_key,
            &*config.rng,
        )),
        (None, None) => None,
    };
    let extension_token = provisional_mint
        .clone()
        .or_else(|| usable_cookie.map(str::to_owned))
        .unwrap_or_default();
    EntryToken {
        provisional_mint,
        extension_token,
    }
}

/// The token to ship as `Set-Cookie` after the handler ran, if any.
///
/// The post-handler session key decides: if the cookie the client will present
/// next no longer verifies against it (typical after `session.regenerate()`), a
/// token for the new key is issued; otherwise only a token minted at entry is sent.
/// The token held at entry was checked or minted against `session_key` there,
/// so it is checked again only against another key.
pub(super) fn replacement_token(
    config: &CsrfConfig,
    issuer: &Issuer,
    provisional_mint: Option<String>,
    cookie_token: Option<&str>,
    session_key: Option<SessionKey>,
    session_key_after: Option<SessionKey>,
) -> Option<String> {
    // The token the client would present next request: either the
    // freshly-provisioned mint (if we issued one) or the cookie
    // they sent this request. Empty string means "no token to
    // present": treat as absent.
    let effective_cookie = provisional_mint
        .as_deref()
        .or(cookie_token)
        .filter(|t| !t.is_empty());
    match (effective_cookie, session_key_after.as_ref()) {
        (Some(existing), Some(key_after))
            if session_key == session_key_after
                || validate_token(existing, key_after.as_bytes(), &config.signing_key) =>
        {
            // Cookie still binds to the post-handler session key
            // (usually because the handler didn't rotate). Mint
            // only if we chose to at entry.
            provisional_mint
        }
        (_, Some(key_after)) => {
            // Either no effective cookie, or the effective cookie
            // no longer binds to the current session key (typical
            // after `session.regenerate()`). Use the issuer's token
            // for the new key: it is the one a handler that rotated
            // may already have embedded in its response body.
            Some(issuer.token_for(*key_after))
        }
        (_, None) => None,
    }
}

pub(super) fn build_cookie(config: &CsrfConfig, token: &str) -> String {
    use cookie::Cookie;

    let mut cookie = Cookie::new(
        config.effective_cookie_name().to_string(),
        token.to_string(),
    );
    // Intentionally NOT HttpOnly; JavaScript needs to read the token to
    // include it in headers (the double-submit pattern requires this).
    cookie.set_http_only(false);
    cookie.set_secure(config.secure);
    cookie.set_same_site(config.same_site);
    cookie.set_path(config.path.as_ref().to_string());
    cookie.to_string()
}
