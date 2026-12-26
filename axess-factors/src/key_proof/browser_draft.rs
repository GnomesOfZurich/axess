//! The wire format of the browser front-end, in one place.
//!
//! The W3C Device Bound Session Credentials draft is still moving. The
//! values below were compared with the editor's draft of 14 December 2026,
//! and Chrome 159 runs against them in `checks/device-keys-browser`. The names, the algorithms, the two
//! response header values, the reading of the two request header values, the
//! proof's layout, the status codes and the member names of the session description are
//! constants or functions here, each with a test that pins it, so a
//! correction of one of them when the draft moves is a change to this file
//! and to that test.
//!
//! Three things the draft also governs are not in this file. Which claims
//! the verifier compares follows [`PROOF_AUDIENCE_CLAIM`] and
//! [`PROOF_KEY_PLACE`], in `key_proof`. The identifier a session is named
//! by (`<tenant>.<device>`, the value of [`SESSION_ID_HEADER`] and of the
//! description's [`session::IDENTIFIER`]) and the composition of the
//! session description (its scope, `include_site` false, the one cookie
//! credential and its attributes) are written by the session layer of
//! axess-core, from the member names here.
//!
//! Header names are lower-case because that is the form an HTTP header name
//! is compared in.

use std::time::Duration;

/// Response header that offers a registration.
pub const REGISTRATION_HEADER: &str = "secure-session-registration";

/// Response header that carries a challenge.
pub const CHALLENGE_HEADER: &str = "secure-session-challenge";

/// Request header that carries a proof.
pub const RESPONSE_HEADER: &str = "secure-session-response";

/// Request header that names the registration a refresh is for.
pub const SESSION_ID_HEADER: &str = "sec-secure-session-id";

/// Request header in which a browser says that it sent the request without
/// the bound cookie on purpose, and why.
pub const SKIPPED_HEADER: &str = "secure-session-skipped";

/// Parameter of an item of [`SKIPPED_HEADER`] that names the registration
/// whose refresh was skipped.
pub const SKIPPED_ID_PARAM: &str = "session_identifier";

/// Parameter of [`REGISTRATION_HEADER`] that names the registration path.
pub const REGISTRATION_PATH_PARAM: &str = "path";

/// Parameter of [`REGISTRATION_HEADER`] that carries the challenge.
pub const REGISTRATION_CHALLENGE_PARAM: &str = "challenge";

/// Parameter of [`CHALLENGE_HEADER`] that names the registration.
pub const CHALLENGE_ID_PARAM: &str = "id";

/// Status of an answer that only hands out a challenge.
pub const CHALLENGE_STATUS: u16 = 403;

/// Status of the answer that ends a registration.
pub const ENDED_STATUS: u16 = 200;

/// Body of the answer that ends a registration.
pub const ENDED_BODY: &str = r#"{"continue":false}"#;

/// The algorithms a registration is offered and a proof may be signed with,
/// the stronger first.
///
/// The draft has a server offer any of `ES256`, `ES384`, `RS256` and `none`
/// and a browser pick one it supports, and does not say that the order
/// counts. The two over an elliptic curve are offered. An RSA key would cost a parser for a modulus its
/// sender chooses, and a registration with `none` holds no key.
pub const PROOF_ALGORITHMS: &[&str] = &["ES384", "ES256"];

/// `typ` of a proof.
pub const PROOF_TYP: &str = "dbsc+jwt";

/// Claim of a proof that holds the challenge it answers.
pub const PROOF_CHALLENGE_CLAIM: &str = "jti";

/// Claim of a proof that names the URL it was made for, when the format has
/// one. `None`: the later revision carries none, and a
/// proof is then bound to its endpoint and its device by the challenge
/// alone, which is single-use and minted for exactly one of each.
pub const PROOF_AUDIENCE_CLAIM: Option<&str> = None;

/// Where a registration proof carries its public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPlace {
    /// In the JOSE header.
    Header,
    /// Among the claims.
    Claims,
}

/// Where a registration proof carries its public key.
pub const PROOF_KEY_PLACE: KeyPlace = KeyPlace::Header;

/// The member, in [`PROOF_KEY_PLACE`], that holds the public key as a JWK.
pub const PROOF_KEY_MEMBER: &str = "jwk";

/// Members of the JSON a registration is answered with.
pub mod session {
    /// The registration's identifier.
    pub const IDENTIFIER: &str = "session_identifier";
    /// The path a refresh is sent to.
    pub const REFRESH_URL: &str = "refresh_url";
    /// The object that says which requests the registration covers.
    pub const SCOPE: &str = "scope";
    /// Member of [`SCOPE`]: the origin covered.
    pub const SCOPE_ORIGIN: &str = "origin";
    /// Member of [`SCOPE`]: whether the whole site is covered.
    pub const SCOPE_INCLUDE_SITE: &str = "include_site";
    /// The list of credentials the registration keeps fresh.
    pub const CREDENTIALS: &str = "credentials";
    /// Member of a credential: its kind.
    pub const CREDENTIAL_TYPE: &str = "type";
    /// The one kind of credential: a cookie.
    pub const CREDENTIAL_TYPE_COOKIE: &str = "cookie";
    /// Member of a credential: the cookie's name.
    pub const CREDENTIAL_NAME: &str = "name";
    /// Member of a credential: the attributes the cookie is set with.
    pub const CREDENTIAL_ATTRIBUTES: &str = "attributes";
    /// The list of hosts outside [`SCOPE`] whose requests may start a
    /// refresh: a host, `*.` and a domain for every host under it, or `*`
    /// for any host. Absent, there are none.
    pub const ALLOWED_REFRESH_INITIATORS: &str = "allowed_refresh_initiators";
}

/// Status of a final refusal at the refresh path: a request that names no
/// session, a value that is no proof, a proof for another request, a
/// signature that is not the key's. It is not [`CHALLENGE_STATUS`], which a
/// browser answers by sending the same refresh again with the challenge it
/// holds, and not 407 or 429, which a browser passes over: the draft has a
/// browser end its session on any other status from 400 to 499.
pub const REFRESH_REFUSED_STATUS: u16 = 400;

/// The string a request header of the draft carries, from the header's
/// value.
///
/// The draft defines the values of [`RESPONSE_HEADER`] and
/// [`SESSION_ID_HEADER`] as structured-field strings, the text in double
/// quotes with any parameters to be ignored, and shows them so; its own
/// algorithm appends the bare value. Both forms are read: the content of a
/// quoted string, or the bare value up to a parameter. `None` for a quoted
/// string that is not closed or that holds a backslash escape: neither a
/// proof nor an identifier contains a character that needs one.
pub fn request_header_string(value: &str) -> Option<&str> {
    let value = value.trim_matches(' ');
    match value.strip_prefix('"') {
        Some(rest) => {
            let end = rest.find(['"', '\\'])?;
            rest[end..].starts_with('"').then_some(&rest[..end])
        }
        None => Some(
            value
                .split(';')
                .next()
                .unwrap_or(value)
                .trim_end_matches(' '),
        ),
    }
}

/// The shortest lifetime of a bound cookie that a browser in steady use can
/// keep fresh.
///
/// The draft leaves how often a browser signs to the browser. Chrome signs
/// six times in nine minutes for a whole site, registrations included, so
/// one signature every 90 seconds; and it refreshes a cookie as soon as a
/// request finds it with 120 seconds or less to live. A cookie that lives
/// 210 seconds is so refreshed every 90 at the soonest. A shorter one spends
/// the quota, and the requests after that go out without it and say
/// [`SkipReason::QuotaExceeded`].
pub const SHORTEST_STEADY_LIFETIME: Duration = Duration::from_secs(120 + 9 * 60 / 6);

/// Why a browser sent a request without refreshing first: an item of
/// [`SKIPPED_HEADER`]. The draft has these three and no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkipReason {
    /// The refresh path could not be reached.
    Unreachable,
    /// The refresh path answered with a fault of the server's.
    ServerError,
    /// The browser chose not to sign, for having signed too often of late.
    QuotaExceeded,
}

impl SkipReason {
    /// Every reason of the draft.
    pub const ALL: [Self; 3] = [Self::Unreachable, Self::ServerError, Self::QuotaExceeded];

    /// The token the draft spells the reason with.
    pub const fn token(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::ServerError => "server_error",
            Self::QuotaExceeded => "quota_exceeded",
        }
    }

    /// The reason a value of [`SKIPPED_HEADER`] gives for the registration
    /// `identifier`: the first item that names it in [`SKIPPED_ID_PARAM`],
    /// when its token is one of the draft's.
    ///
    /// The value is a structured-field list of tokens with parameters, one
    /// item a registration. Any client can send any value, so what this
    /// answers is a claim about the browser and never a proof of anything.
    /// `None` for a value that is not such a list as far as it is read: a
    /// string not closed, a backslash outside a string, or one in a string
    /// before anything but a double quote or another backslash.
    pub fn read(value: &str, identifier: &str) -> Option<Self> {
        let mut list = Some(value);
        while let Some(rest) = list {
            let (item, after) = split_outside_strings(rest, b',')?;
            let (token, mut parameters) = split_outside_strings(item, b';')?;
            // The last of a repeated parameter is the one that counts.
            let mut named = false;
            while let Some(rest) = parameters {
                let (parameter, after) = split_outside_strings(rest, b';')?;
                if let Some((SKIPPED_ID_PARAM, value)) = parameter.trim().split_once('=') {
                    named = value
                        .strip_prefix('"')
                        .and_then(|value| value.strip_suffix('"'))
                        .is_some_and(|value| value == identifier);
                }
                parameters = after;
            }
            if named {
                let token = token.trim();
                return Self::ALL.into_iter().find(|reason| reason.token() == token);
            }
            list = after;
        }
        None
    }
}

/// `text` up to the first `separator` outside a structured-field string, and
/// what follows it. `None` when a string before it is not closed, or at a
/// backslash that escapes nothing: in a string it stands before a double
/// quote or another backslash, and outside one it has no place.
fn split_outside_strings(text: &str, separator: u8) -> Option<(&str, Option<&str>)> {
    let mut quoted = false;
    let mut bytes = text.bytes().enumerate();
    while let Some((at, byte)) = bytes.next() {
        match byte {
            b'"' => quoted = !quoted,
            b'\\' if quoted && matches!(bytes.next(), Some((_, b'"' | b'\\'))) => {}
            b'\\' => return None,
            _ if byte == separator && !quoted => {
                return Some((&text[..at], Some(&text[at + 1..])));
            }
            _ => {}
        }
    }
    (!quoted).then_some((text, None))
}

/// The value of [`REGISTRATION_HEADER`]: a structured-field inner list of
/// the algorithms offered ([`PROOF_ALGORITHMS`]), separated by single spaces,
/// with the registration path and the challenge the registration proof must
/// answer as its parameters.
pub fn registration_header_value(algorithms: &str, path: &str, challenge: &str) -> String {
    format!(
        "({algorithms});{REGISTRATION_PATH_PARAM}=\"{path}\";\
         {REGISTRATION_CHALLENGE_PARAM}=\"{challenge}\""
    )
}

/// The value of [`CHALLENGE_HEADER`]: the challenge as a quoted string,
/// with the identifier of the session it is for as its parameter.
pub fn challenge_header_value(challenge: &str, identifier: &str) -> String {
    format!("\"{challenge}\";{CHALLENGE_ID_PARAM}=\"{identifier}\"")
}

#[cfg(test)]
mod tests;
