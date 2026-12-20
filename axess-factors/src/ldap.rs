//! LDAP simple-bind authentication (`ldap` feature): verify credentials
//! against Active Directory or any LDAP-compatible directory.
//!
//! # Architecture
//!
//! [`LdapProvider`] is the abstraction. Production code uses
//! [`LdapProviderConfig`] (wraps `ldap3`). Tests use `MockLdapProvider`, which is
//! compiled under `cfg(test)` or the `testing` feature only. The health check
//! lives in axess-core, as an implementation of its own trait.
//!
//! The provider is attached to the orchestrator's `AuthnService` via
//! `with_ldap` and triggered when the current factor is the orchestrator's
//! `FactorKind::LdapBind`. The user submits a `FactorCredential::Password`
//! with the same input but a different verification backend.
//!
//! # Active Directory
//!
//! For AD, set `bind_dn_template` to `"{user}@corp.example.com"` (UPN format)
//! or `"CORP\\{user}"` (down-level logon). For OpenLDAP/389ds, use
//! `"uid={user},ou=people,dc=example,dc=com"`.
//!
//! # Group membership
//!
//! After a successful bind, the provider can optionally search for group
//! memberships. Configure [`LdapGroupSearch`] to extract groups from the
//! directory. The groups are returned in [`LdapBindResult`]; the
//! orchestrator's LDAP factor stores them on the session that logged in,
//! where `ReadOnlySession::ldap_groups` (axess-core) reads them for the
//! application to map to roles or Cedar entities. The search is bounded in
//! entries and in the directory's time, and a result cut short at either
//! bound refuses the login rather than return a partial list.
//!
//! # Health checks
//!
//! `LdapProviderConfig` implements axess-core's `HealthCheck` trait via
//! an extension impl in `axess-core` (local trait, foreign type; allowed
//! by the orphan rule). It connects through
//! [`check_reachable`](LdapProvider::check_reachable), with the transport
//! settings a login uses. Adopters using axess-core's composite health
//! aggregator see `LdapProviderConfig` participate without any extra
//! wiring; standalone consumers of `axess-factors::ldap` get the
//! verifier types without the axess-core HealthCheck dep.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

mod group_search;

// ── Error ────────────────────────────────────────────────────────────────────

/// The most bytes of the directory's own text an error carries: a
/// diagnostic message, or a client error that quotes one.
const DIRECTORY_TEXT_LOG_BYTES: usize = 256;

/// Text the directory wrote, as an error carries it: every character
/// [`escapes`](crate::log_text::escapes) names (control characters, the line
/// and paragraph separators, bidirectional controls, zero-width characters,
/// the byte order mark, the Hangul fillers) escaped, and the whole cut at
/// [`DIRECTORY_TEXT_LOG_BYTES`]. A directory is a remote party, and callers
/// log these errors.
fn directory_text(text: &str) -> String {
    crate::log_text::log_safe(text, DIRECTORY_TEXT_LOG_BYTES)
}

/// Errors returned by the LDAP provider during connect, bind, or search operations.
#[derive(Debug, thiserror::Error)]
pub enum LdapError {
    /// Network-level failure while establishing or using the LDAP connection.
    #[error("LDAP connection failed: {0}")]
    Connection(String),

    /// Bind operation rejected by the directory due to invalid credentials.
    #[error("LDAP bind failed (invalid credentials)")]
    InvalidCredentials,

    /// The directory answered the bind with a result code that is not a
    /// verdict on the credential: `busy` (51), `unavailable` (52),
    /// `unwillingToPerform` (53), `operationsError` (1), or any other code
    /// outside the credential set listed on
    /// [`LdapProvider::verify_bind`]. `text` is the directory's diagnostic
    /// message, which may name the server; log it, do not show it. It is
    /// carried with every character [`escapes`](crate::log_text::escapes)
    /// names (control characters, the line and paragraph separators,
    /// bidirectional controls, zero-width characters, the byte order mark,
    /// the Hangul fillers) escaped and cut at 256 bytes. The
    /// orchestrator answers an external-service error and counts no failed
    /// attempt, where `InvalidCredentials` feeds the lockout.
    #[error("LDAP directory could not perform the bind: rc={rc} {text}")]
    Directory {
        /// The LDAP result code (RFC 4511 appendix A).
        rc: u32,
        /// The directory's diagnostic message, possibly empty.
        text: String,
    },

    /// Directory search failed (e.g. invalid filter or insufficient privileges).
    #[error("LDAP search failed: {0}")]
    Search(String),

    /// Operation exceeded the configured deadline before completing.
    #[error("LDAP operation timed out")]
    Timeout,

    /// Provider configuration is invalid or incomplete.
    #[error("LDAP configuration error: {0}")]
    Config(String),
}

// ── Result types ─────────────────────────────────────────────────────────────

/// Result of a successful LDAP bind.
#[derive(Debug, Clone)]
pub struct LdapBindResult {
    /// The distinguished name of the authenticated user.
    pub bind_dn: String,
    /// Group memberships (empty if group search is not configured).
    pub groups: Vec<String>,
}

// ── LdapProvider trait ───────────────────────────────────────────────────────

/// Abstraction over LDAP bind operations.
///
/// Production: [`LdapProviderConfig`].
/// Tests: `MockLdapProvider` (`testing` feature).
pub trait LdapProvider: Send + Sync + 'static {
    /// Attempt a simple bind with the given DN and password.
    ///
    /// `identifier` is the user's login name (before template expansion),
    /// used for group search filters. `bind_dn` is the fully-constructed DN.
    ///
    /// Returns the bind result (including group memberships if configured)
    /// on success, or [`LdapError::InvalidCredentials`] on a wrong password
    /// (or an unknown or unbindable DN). A directory that could not judge
    /// the password (busy, unavailable, unwilling, a server error) answers
    /// [`LdapError::Directory`]; an implementation that cannot tell must not
    /// answer `InvalidCredentials`, since that counts against the user.
    fn verify_bind<'a>(
        &'a self,
        identifier: &'a str,
        bind_dn: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LdapBindResult, LdapError>> + Send + 'a>>;

    /// Construct the bind DN for a given user identifier.
    ///
    /// Uses the provider's `bind_dn_template` to map a login identifier
    /// (e.g. `"alice"`) to a bind DN (e.g. `"alice@corp.example.com"`).
    fn build_bind_dn(&self, identifier: &str) -> String;

    /// Whether the directory can be reached with this provider's transport
    /// settings, without sending a credential.
    ///
    /// Consulted before a running service swaps this provider in
    /// (`RequestAuthnService::reload_ldap_as`). The default refuses: a provider that
    /// cannot say whether its directory answers is not swapped in unchecked,
    /// so override it to connect (and unbind) or to return `Ok(())` where a
    /// check is not meaningful. Nothing on the login path calls it.
    fn check_reachable(&self) -> Pin<Box<dyn Future<Output = Result<(), LdapError>> + Send + '_>> {
        Box::pin(async {
            Err(LdapError::Config(
                "this LDAP provider does not implement check_reachable; \
                 a reload cannot verify its directory"
                    .into(),
            ))
        })
    }
}

// ── Group search config ──────────────────────────────────────────────────────

pub use group_search::LdapGroupSearch;

// ── Connection driver ────────────────────────────────────────────────────────

/// Run a connection's driver on a task of its own: the `Ldap` handle makes
/// progress only while the driver is polled. Runtime plumbing, not a clock
/// or RNG. The task ends when the last handle is dropped, which the step
/// timeouts do on expiry. A driver that fails (the socket, TLS, or bytes
/// that are no LDAP message) logs why at warn, with the text escaped and cut
/// as [`directory_text`] does, since the operation waiting on it sees only a
/// closed connection.
fn spawn_driver(conn: ldap3::LdapConnAsync) {
    tokio::spawn(async move {
        if let Err(error) = conn.drive().await {
            tracing::warn!(
                target: "axess::factors::ldap",
                error = %directory_text(&error.to_string()),
                "LDAP connection ended with an error",
            );
        }
    });
}

// ── LdapProviderConfig ───────────────────────────────────────────────────────

/// Production LDAP provider wrapping the `ldap3` crate.
///
/// # TLS requirements
///
/// LDAP simple bind transmits passwords in the protocol data unit. Always use
/// TLS to protect credentials on the wire:
///
/// - **Preferred:** `ldaps://` URLs (TLS from the first byte, port 636).
/// - **Alternative:** `ldap://` with `.with_starttls()` (upgrades to TLS after connect, port 389).
///
/// Certificate validation uses the system CA trust store (via rustls). For
/// private CAs (common in enterprise AD deployments), install the CA
/// certificate in the OS trust store or use the `SSL_CERT_FILE` /
/// `SSL_CERT_DIR` environment variables.
///
/// A TLS connection runs on the rustls crypto provider the process
/// installed. With none installed it is refused with [`LdapError::Config`]
/// before a connection is opened, rather than made on the provider rustls
/// would pick from its crate features (or a panic, where the build names
/// two). Install one at start; with axess-core,
/// `axess_core::tls::install_default_provider` installs aws-lc-rs.
///
/// Plain `ldap://` without STARTTLS sends credentials in cleartext. It is
/// refused at bind time unless the host is exactly `localhost`, `127.0.0.1`
/// or `[::1]`, or the operator has said so with
/// [`allow_cleartext`](Self::allow_cleartext). An `ldapi://` URL (a Unix
/// domain socket, `ldapi://%2Fvar%2Frun%2Fslapd%2Fldapi`) never leaves the
/// host and is not refused.
///
/// # Result codes
///
/// A bind the directory answers with `invalidCredentials` (49),
/// `inappropriateAuthentication` (48) or `noSuchObject` (32) is
/// [`LdapError::InvalidCredentials`]: a verdict on what the user typed,
/// which the orchestrator counts towards the lockout. Any other non-zero
/// code (`busy`, `unavailable`, `unwillingToPerform`, `operationsError`, a
/// server error) is [`LdapError::Directory`], which the orchestrator
/// answers as an external-service error without counting an attempt, so a
/// directory outage locks nobody out.
pub struct LdapProviderConfig {
    /// LDAP server URL (e.g. `"ldap://ad.example.com:389"` or
    /// `"ldaps://ad.example.com:636"`).
    pub url: String,
    /// Template for constructing the bind DN from the user identifier.
    /// `{user}` is replaced with the login identifier.
    ///
    /// Active Directory: `"{user}@corp.example.com"` (UPN) or `"CORP\\{user}"`
    /// OpenLDAP: `"uid={user},ou=people,dc=example,dc=com"`
    pub bind_dn_template: String,
    /// Use STARTTLS on plain LDAP connections. Ignored for `ldaps://` URLs.
    pub starttls: bool,
    /// Upper bound on connecting and on each step after it (the bind, then
    /// the group search): a server that accepts the connection and then
    /// stops answering ends in [`LdapError::Timeout`] instead of holding the
    /// login open. Rounded up to whole seconds, it is also the time limit the
    /// group search asks the directory for. Default: 5 seconds.
    pub connection_timeout: Duration,
    /// Optional group membership search after successful bind.
    pub group_search: Option<LdapGroupSearch>,
    /// Explicit opt-in to send the password over a non-loopback `ldap://`
    /// connection without STARTTLS. Default: false (such a bind is refused
    /// with [`LdapError::Config`] before any connection is opened).
    pub allow_cleartext: bool,
}

/// Extract the host of an LDAP URL: strips the scheme, any userinfo, the
/// path and the port, and keeps IPv6 brackets. `None` when the URL has no
/// authority.
fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        let end = stripped.find(']')?;
        &hostport[..end + 2]
    } else {
        hostport.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

/// True when the URL's scheme is `scheme` (given with its `://`), compared
/// without regard to case.
fn has_scheme(url: &str, scheme: &str) -> bool {
    url.get(..scheme.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
}

/// Whether a bind result code is the directory's verdict on the DN and
/// password the user gave (RFC 4511 appendix A): `invalidCredentials` (49),
/// `inappropriateAuthentication` (48, the entry cannot bind this way) and
/// `noSuchObject` (32, no entry at the DN). Every other non-zero code
/// (`busy`, `unavailable`, `unwillingToPerform`, `operationsError`, a
/// protocol or server error) says nothing about the credential and must
/// not count against the user.
fn is_credential_verdict(rc: u32) -> bool {
    matches!(rc, 32 | 48 | 49)
}

/// True when the URL's host is exactly a loopback name or address. A
/// substring test would accept `ldap://localhost.evil.example`.
fn is_loopback_url(url: &str) -> bool {
    url_host(url)
        .is_some_and(|h| h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "[::1]")
}

impl LdapProviderConfig {
    /// Create a new LDAP provider configuration.
    ///
    /// # Arguments
    ///
    /// * `url`: LDAP server URL (`ldap://` or `ldaps://`)
    /// * `bind_dn_template`: template with `{user}` placeholder
    pub fn new(url: impl Into<String>, bind_dn_template: impl Into<String>) -> Self {
        let url = url.into();
        Self {
            url,
            bind_dn_template: bind_dn_template.into(),
            starttls: false,
            connection_timeout: Duration::from_secs(5),
            group_search: None,
            allow_cleartext: false,
        }
    }

    /// Permit a cleartext simple bind to a non-loopback `ldap://` host. The
    /// password then crosses the network unencrypted; use only on a trusted
    /// segment you have accepted that for.
    pub fn allow_cleartext(mut self) -> Self {
        self.allow_cleartext = true;
        self
    }

    /// True when a bind would send the password in cleartext to a host that
    /// is not loopback, and the operator has not opted in. An `ldapi://`
    /// URL is a Unix domain socket on this host: nothing crosses a network,
    /// so it is local like loopback.
    fn refuses_cleartext(&self) -> bool {
        let local = has_scheme(&self.url, "ldapi://") || is_loopback_url(&self.url);
        !has_scheme(&self.url, "ldaps://") && !self.starttls && !self.allow_cleartext && !local
    }

    /// Enable STARTTLS on plain LDAP connections.
    pub fn with_starttls(mut self) -> Self {
        self.starttls = true;
        self
    }

    /// Set the timeout for connecting and for each step after it; see
    /// [`connection_timeout`](Self::connection_timeout).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.connection_timeout = timeout;
        self
    }

    /// Configure group membership search after successful bind.
    pub fn with_group_search(mut self, search: LdapGroupSearch) -> Self {
        self.group_search = Some(search);
        self
    }

    /// True when the connection is made over TLS: an `ldaps://` URL, or
    /// STARTTLS on an `ldap://` one. The scheme is read as the directory
    /// client reads it, with a URL parser, which trims spaces and control
    /// characters around the URL and drops a tab or a line break inside it,
    /// so no spelling that connects over TLS passes as one that does not. A
    /// URL the parser refuses connects nowhere.
    fn uses_tls(&self) -> bool {
        url::Url::parse(&self.url).is_ok_and(|url| match url.scheme() {
            "ldaps" => true,
            "ldap" => self.starttls,
            _ => false,
        })
    }

    /// Open a connection with the transport settings (TLS, STARTTLS and the
    /// cleartext refusal) and the connection timeout, its driver running.
    async fn connect(&self) -> Result<ldap3::Ldap, LdapError> {
        if self.refuses_cleartext() {
            return Err(LdapError::Config(
                "plain ldap:// to a non-loopback host would send the password in \
                 cleartext; use ldaps://, with_starttls(), or allow_cleartext()"
                    .into(),
            ));
        }
        if self.uses_tls() && rustls::crypto::CryptoProvider::get_default().is_none() {
            return Err(LdapError::Config(
                "no rustls crypto provider is installed for the process; install one at \
                 start before connecting to a directory over TLS"
                    .into(),
            ));
        }
        let settings = ldap3::LdapConnSettings::new()
            .set_conn_timeout(self.connection_timeout)
            .set_starttls(self.starttls);
        let (conn, ldap) = tokio::time::timeout(
            self.connection_timeout,
            ldap3::LdapConnAsync::with_settings(settings, &self.url),
        )
        .await
        .map_err(|_| LdapError::Timeout)?
        .map_err(|e| LdapError::Connection(directory_text(&e.to_string())))?;
        spawn_driver(conn);
        Ok(ldap)
    }
}

impl LdapProvider for LdapProviderConfig {
    fn verify_bind<'a>(
        &'a self,
        identifier: &'a str,
        bind_dn: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LdapBindResult, LdapError>> + Send + 'a>> {
        Box::pin(async move {
            // A simple bind with an empty password is an UNAUTHENTICATED bind
            // (RFC 4513 §5.1.2): directories that allow it answer rc=0 for any
            // known DN, so an empty password would log any known user in. It
            // is refused here, before a connection is opened.
            if password.is_empty() {
                return Err(LdapError::InvalidCredentials);
            }
            let mut ldap = self.connect().await?;

            // The bind and the group search each get the connection
            // timeout; without it a server that accepts the socket and goes
            // quiet would hold the login open indefinitely.
            let result =
                tokio::time::timeout(self.connection_timeout, ldap.simple_bind(bind_dn, password))
                    .await
                    .map_err(|_| LdapError::Timeout)?
                    .map_err(|e| LdapError::Connection(directory_text(&e.to_string())))?;

            if result.rc != 0 {
                let _ = ldap.unbind().await;
                if is_credential_verdict(result.rc) {
                    return Err(LdapError::InvalidCredentials);
                }
                return Err(LdapError::Directory {
                    rc: result.rc,
                    text: directory_text(&result.text),
                });
            }

            // Optionally search for group memberships using the original
            // identifier (not parsed from the DN; avoids fragile extraction).
            let groups = match &self.group_search {
                Some(search) => tokio::time::timeout(
                    self.connection_timeout,
                    group_search::search_groups(
                        search,
                        self.connection_timeout,
                        &mut ldap,
                        bind_dn,
                        identifier,
                    ),
                )
                .await
                .map_err(|_| LdapError::Timeout)??,
                None => Vec::new(),
            };

            let _ = ldap.unbind().await;

            Ok(LdapBindResult {
                bind_dn: bind_dn.to_string(),
                groups,
            })
        })
    }

    fn build_bind_dn(&self, identifier: &str) -> String {
        self.bind_dn_template
            .replace("{user}", &ldap_dn_escape(identifier))
    }

    fn check_reachable(&self) -> Pin<Box<dyn Future<Output = Result<(), LdapError>> + Send + '_>> {
        Box::pin(async move {
            let mut ldap = self.connect().await?;
            let _ = ldap.unbind().await;
            Ok(())
        })
    }
}

// ── MockLdapProvider ─────────────────────────────────────────────────────────

#[cfg(any(test, feature = "testing"))]
/// Test double for [`LdapProvider`]. Configure accepted credentials via
/// [`with_user`](MockLdapProvider::with_user); unconfigured users and
/// wrong passwords are rejected.
pub struct MockLdapProvider {
    bind_dn_template: String,
    users: std::collections::HashMap<String, MockLdapUser>,
}

#[cfg(any(test, feature = "testing"))]
struct MockLdapUser {
    password: String,
    groups: Vec<String>,
}

#[cfg(any(test, feature = "testing"))]
impl MockLdapProvider {
    /// Create a new mock with the given bind DN template.
    pub fn new(bind_dn_template: impl Into<String>) -> Self {
        Self {
            bind_dn_template: bind_dn_template.into(),
            users: std::collections::HashMap::new(),
        }
    }

    /// Register a user that will pass LDAP bind verification.
    ///
    /// `identifier` is the login name (before template expansion).
    /// `password` is the expected password.
    /// `groups` are the group names returned after bind.
    pub fn with_user(mut self, identifier: &str, password: &str, groups: Vec<&str>) -> Self {
        let bind_dn = self
            .bind_dn_template
            .replace("{user}", &ldap_dn_escape(identifier));
        self.users.insert(
            bind_dn,
            MockLdapUser {
                password: password.to_string(),
                groups: groups.into_iter().map(|s| s.to_string()).collect(),
            },
        );
        self
    }
}

#[cfg(any(test, feature = "testing"))]
impl LdapProvider for MockLdapProvider {
    fn verify_bind<'a>(
        &'a self,
        _: &'a str,
        bind_dn: &'a str,
        password: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LdapBindResult, LdapError>> + Send + 'a>> {
        Box::pin(async move {
            // The real provider refuses an empty password as an unauthenticated
            // bind; the mock must not be more permissive than the thing it mocks.
            if password.is_empty() {
                return Err(LdapError::InvalidCredentials);
            }
            let user = self
                .users
                .get(bind_dn)
                .ok_or(LdapError::InvalidCredentials)?;

            // Constant-time comparison even in test code; good practice and
            // prevents timing side-channels in development/staging environments
            // that may use the mock with real traffic.
            use subtle::ConstantTimeEq;
            let matches: bool = user.password.as_bytes().ct_eq(password.as_bytes()).into();
            if !matches {
                return Err(LdapError::InvalidCredentials);
            }

            Ok(LdapBindResult {
                bind_dn: bind_dn.to_string(),
                groups: user.groups.clone(),
            })
        })
    }

    fn build_bind_dn(&self, identifier: &str) -> String {
        self.bind_dn_template
            .replace("{user}", &ldap_dn_escape(identifier))
    }

    fn check_reachable(&self) -> Pin<Box<dyn Future<Output = Result<(), LdapError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

/// Expand `{dn}` and `{user}` in a group filter template in one pass, so a
/// placeholder-looking text inside a substituted value is left alone.
fn expand_group_filter(template: &str, bind_dn: &str, identifier: &str) -> String {
    let dn = ldap_filter_escape(bind_dn);
    let user = ldap_filter_escape(identifier);
    let mut out = String::with_capacity(template.len() + dn.len());
    let mut rest = template;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some(t) = tail.strip_prefix("{dn}") {
            out.push_str(&dn);
            rest = t;
        } else if let Some(t) = tail.strip_prefix("{user}") {
            out.push_str(&user);
            rest = t;
        } else {
            out.push('{');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

// ── LDAP filter escaping (RFC 4515) ──────────────────────────────────────────

/// Escape a string for safe substitution into an LDAP Distinguished Name
/// per RFC 4514 section 2.4.
///
/// Escapes: NUL (as `\00`), the DN special characters `" + ,; < > \`, plus
/// `#` at the start of the string and space at the start or end. Other
/// control characters are hex-escaped. Everything else, including interior
/// spaces and non-ASCII letters, passes through unchanged: a DN is a
/// string of Unicode characters, and escaping those would name a different
/// entry than the user's.
///
/// Safe for both DN templates (`uid={user},ou=…`) and UPN templates
/// (`{user}@corp.example.com`).
fn ldap_dn_escape(input: &str) -> String {
    let len = input.chars().count();
    let mut out = String::with_capacity(input.len());
    for (i, ch) in input.chars().enumerate() {
        match ch {
            '\0' => out.push_str("\\00"),
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            '#' if i == 0 => out.push_str("\\#"),
            ' ' if i == 0 || i + 1 == len => out.push_str("\\ "),
            c if c.is_control() => {
                let mut buf = [0u8; 4];
                for byte in c.encode_utf8(&mut buf).bytes() {
                    out.push_str(&format!("\\{byte:02x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Escape a string for safe inclusion in an LDAP search filter per RFC 4515.
///
/// Escapes all bytes outside the printable ASCII range (0x20..=0x7E) plus the
/// four filter-special characters (`*`, `(`, `)`, `\`). Each escaped byte is
/// written as `\XX` where XX is the two-digit hex value.
fn ldap_filter_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &byte in input.as_bytes() {
        match byte {
            // Printable ASCII excluding filter-special characters.
            0x20..=0x7E if byte != b'*' && byte != b'(' && byte != b')' && byte != b'\\' => {
                out.push(byte as char);
            }
            // Everything else: control chars, high-bit bytes, and filter specials.
            _ => {
                out.push_str(&format!("\\{byte:02x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
