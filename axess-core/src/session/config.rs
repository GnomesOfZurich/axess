//! Session configuration: cookie attributes and TTL, with a builder for ergonomic construction.
//!
//! # Example
//!
//! ```rust
//! use axess_core::session::config::SessionConfig;
//! use std::time::Duration;
//!
//! let config = SessionConfig::builder()
//!     .ttl(Duration::from_secs(7200))
//!     .cookie_name("my.sid")
//!     .secure(true)
//!     .same_site(axess_core::session::config::SameSite::Strict)
//!     .http_only(true)
//!     .build();
//! ```

use crate::session::data::CustomLimits;
use std::sync::Arc;
use std::time::Duration;

// Re-export SameSite so callers do not need `cookie` in their Cargo.toml.
pub use cookie::SameSite;

/// Default cookie name when the cookie is `Secure` and scoped to `/`.
const DEFAULT_COOKIE_NAME: &str = "__Host-axess.sid";
/// Cookie name used instead of [`DEFAULT_COOKIE_NAME`] when the config does
/// not name a cookie and the `__Host-` prefix cannot hold (`Secure` off, or a
/// `Path` other than `/`): browsers drop a prefixed cookie that breaks those
/// rules, so the unprefixed name is the one that still works.
const FALLBACK_COOKIE_NAME: &str = "axess.sid";
const DEFAULT_TTL: Duration = Duration::from_secs(24 * 60 * 60); // 24 hours
const DEFAULT_MAX_AUTHENTICATED_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60); // 7 days
const DEFAULT_MAX_IMPERSONATION_AGE: Duration = Duration::from_secs(60 * 60); // 1 hour
/// Default maximum size of serialized custom session data (64 KiB).
pub(crate) const DEFAULT_MAX_CUSTOM_BYTES: usize = 64 * 1024;

/// Session configuration controlling cookie attributes and session lifetime.
///
/// Construct via [`SessionConfig::builder()`] (or
/// [`SessionConfig::default()`] for production-safe defaults): fields
/// are crate-private so struct-literal construction cannot bypass the
/// validation `SessionConfigBuilder::build` performs (`__Host-` prefix
/// requires `secure=true`, a TTL of a second or more, non-empty cookie
/// name). The same checks run when the layer is built from a config, so the
/// layer's own `with_*` setters cannot bypass them either.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub(crate) ttl: Duration,
    pub(crate) cookie_name: Arc<str>,
    /// `true` when the name was chosen by the caller. A name nobody chose is
    /// resolved by [`finalize`](Self::finalize) against `secure` and `path`.
    pub(crate) cookie_name_explicit: bool,
    pub(crate) secure: bool,
    pub(crate) same_site: SameSite,
    pub(crate) http_only: bool,
    pub(crate) path: Arc<str>,
    pub(crate) max_custom_bytes: usize,
    /// The custom data's limits under the store the sessions are built on:
    /// `None` until an assembly has checked the cap against the store.
    pub(crate) custom_limits: Option<CustomLimits>,
    pub(crate) max_authenticated_age: Option<Duration>,
    pub(crate) max_impersonation_age: Option<Duration>,
}

impl SessionConfig {
    /// Session time-to-live in the store and `Max-Age` on the cookie.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Cookie name (default: `"__Host-axess.sid"`, or `"axess.sid"` when the
    /// cookie is not `Secure` or its `Path` is not `/`, where the prefix
    /// could not hold).
    ///
    /// The default carries the `__Host-` prefix. Browsers refuse to set a `__Host-` cookie
    /// unless `Secure=true`, `Path="/"`, and the cookie has no `Domain`
    /// attribute: together these prevent subdomain-scoped overwrites and
    /// cross-host injection that the bare name does not. The
    /// [`SessionConfigBuilder`] enforces these constraints at
    /// construction time.
    pub fn cookie_name(&self) -> &str {
        &self.cookie_name
    }

    /// `Secure` cookie flag (default: `true`; disable only for local HTTP dev).
    pub fn secure(&self) -> bool {
        self.secure
    }

    /// `SameSite` policy (default: `Lax`).
    ///
    /// `Lax` is the right default for axess: the OAuth/OIDC callback flow
    /// depends on the cookie being delivered on the IdP's top-level GET
    /// redirect back to the application, which `Strict` would strip.
    /// Applications MUST therefore layer their own CSRF defence on every
    /// state-changing POST/PUT/DELETE; the bundled
    /// [`axess_core::middleware::csrf`](crate::middleware::csrf) module
    /// does this, but it is opt-in.
    pub fn same_site(&self) -> SameSite {
        self.same_site
    }

    /// `HttpOnly` cookie flag (default: `true`).
    pub fn http_only(&self) -> bool {
        self.http_only
    }

    /// Cookie `Path` attribute (default: `"/"`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Maximum size (in bytes) of serialized custom session data
    /// (default: 64 KiB; `0` disables the limit). Prevents session-bloat
    /// DoS where an attacker inflates the custom JSON bag to exhaust
    /// storage. The session store's row must hold it beside what the library
    /// puts there, which the assembly's `sessions(..)` checks.
    pub fn max_custom_bytes(&self) -> usize {
        self.max_custom_bytes
    }

    /// Absolute cap on how long an authenticated session may live, measured
    /// from its login (default: 7 days; `None` means no cap, so the sliding
    /// [`ttl`](Self::ttl) is the only bound). A session whose login is older
    /// than this is ended on its next request, however recently it was used
    /// and however recently it stepped up. So is one whose login is dated
    /// more than a minute ahead of the layer's clock, which was set back
    /// since: how old it is cannot be told.
    pub fn max_authenticated_age(&self) -> Option<Duration> {
        self.max_authenticated_age
    }

    /// Cap on how long an impersonated session may live, measured from when
    /// `begin_impersonation` made it (default: 1 hour; `None` means no cap).
    /// A session whose impersonation is older than this is ended on its next
    /// request.
    pub fn max_impersonation_age(&self) -> Option<Duration> {
        self.max_impersonation_age
    }
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_TTL,
            cookie_name: DEFAULT_COOKIE_NAME.into(),
            cookie_name_explicit: false,
            secure: true,
            same_site: SameSite::Lax,
            http_only: true,
            path: "/".into(),
            max_custom_bytes: DEFAULT_MAX_CUSTOM_BYTES,
            custom_limits: None,
            max_authenticated_age: Some(DEFAULT_MAX_AUTHENTICATED_AGE),
            max_impersonation_age: Some(DEFAULT_MAX_IMPERSONATION_AGE),
        }
    }
}

impl SessionConfig {
    /// The limits custom data is held to: those an assembly settled with
    /// the store ([`with_row_limit`](Self::with_row_limit)), else the cap.
    pub(crate) fn custom_limits(&self) -> CustomLimits {
        self.custom_limits
            .unwrap_or(CustomLimits::cap(self.max_custom_bytes))
    }

    /// Settle the cap with a store whose largest sealed row is `row` bytes
    /// (`None` states no largest), or refuse a cap the row cannot hold,
    /// naming every number.
    pub(crate) fn with_row_limit(mut self, row: Option<usize>) -> Result<Self, String> {
        let limits = CustomLimits::within_row(self.max_custom_bytes, row)?;
        self.custom_limits = Some(limits);
        Ok(self)
    }

    /// Create a [`SessionConfigBuilder`] with production-safe defaults.
    pub fn builder() -> SessionConfigBuilder {
        SessionConfigBuilder(SessionConfig::default())
    }

    /// Resolve a cookie name nobody chose against `secure` and `path`, then
    /// check the invariants every config must satisfy.
    ///
    /// Returns the resolved config. Runs from the builder's `build`, after
    /// every setter, so the order the setters were called in does not
    /// matter.
    ///
    /// # Panics
    ///
    /// Panics with the message of [`checked`](Self::checked)'s refusal.
    pub(crate) fn finalize(self) -> Self {
        match self.checked() {
            Ok(config) => config,
            Err(refusal) => panic!("{refusal}"),
        }
    }

    /// [`finalize`](Self::finalize) without the panic: the resolved config,
    /// or the refusal naming the setting. A refusal is a `ttl` below one
    /// second, a cookie name that is empty or not a valid cookie token, a
    /// `__Host-` or `__Secure-` name without `Secure`, a `__Host-` name with a
    /// `Path` other than `/`, `SameSite=None` without `Secure` (browsers
    /// reject that combination), a path that does not start with `/` or holds
    /// `;` or a control character, or an age cap of zero.
    pub(crate) fn checked(mut self) -> Result<Self, String> {
        if !self.cookie_name_explicit {
            self.cookie_name = if self.secure && self.path.as_ref() == "/" {
                DEFAULT_COOKIE_NAME.into()
            } else {
                FALLBACK_COOKIE_NAME.into()
            };
        }
        match self.refusal() {
            Some(refusal) => Err(refusal),
            None => Ok(self),
        }
    }

    fn refusal(&self) -> Option<String> {
        // The cookie's `Max-Age` counts whole seconds: below one it is zero,
        // which tells the browser to drop the cookie.
        if self.ttl.as_secs() == 0 {
            return Some(
                "SessionConfig: ttl must be > 0, one second at least (sessions would expire \
                 immediately)"
                    .to_owned(),
            );
        }
        let name: &str = &self.cookie_name;
        if name.is_empty() {
            return Some("SessionConfig: cookie_name must not be empty".to_owned());
        }
        if !name.bytes().all(is_cookie_token_byte) {
            return Some(format!(
                "SessionConfig: cookie name `{name}` contains characters that are not valid in a cookie name"
            ));
        }
        let needs_secure = has_prefix_ignoring_case(name, "__Host-")
            || has_prefix_ignoring_case(name, "__Secure-");
        if needs_secure && !self.secure {
            return Some(format!(
                "SessionConfig: cookie name `{name}` requires `secure = true`"
            ));
        }
        if has_prefix_ignoring_case(name, "__Host-") && self.path.as_ref() != "/" {
            return Some(format!(
                "SessionConfig: cookie name `{name}` requires `path = \"/\"`"
            ));
        }
        if !is_valid_cookie_path(&self.path) {
            return Some(
                "SessionConfig: path must start with '/' and contain no ';' or control characters"
                    .to_owned(),
            );
        }
        if self.max_authenticated_age.is_some_and(|a| a.is_zero()) {
            return Some(
                "SessionConfig: max_authenticated_age must be > 0 (every session would end at once)"
                    .to_owned(),
            );
        }
        if self.max_impersonation_age.is_some_and(|a| a.is_zero()) {
            return Some(
                "SessionConfig: max_impersonation_age must be > 0 (every impersonation would end at once)"
                    .to_owned(),
            );
        }
        if self.same_site == SameSite::None && !self.secure {
            return Some(
                "SessionConfig: `SameSite=None` requires `secure = true` (browsers reject the cookie otherwise)"
                    .to_owned(),
            );
        }
        None
    }
}

/// Whether `name` starts with `prefix`, ignoring ASCII case: browsers read the
/// `__Host-` and `__Secure-` cookie-name prefixes case-insensitively
/// (RFC 6265bis), so `__HOST-sid` is held to the rules of `__Host-`.
pub(crate) fn has_prefix_ignoring_case(name: &str, prefix: &str) -> bool {
    name.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Whether `path` can be written as a cookie `Path` attribute as given: it
/// starts with `/` and holds only printable ASCII other than `;`, so it
/// cannot carry another attribute or break the header.
pub(crate) fn is_valid_cookie_path(path: &str) -> bool {
    path.starts_with('/') && path.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b';')
}

/// RFC 6265 `token` characters: what a cookie name may contain.
pub(crate) fn is_cookie_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Warn that a path other than `/` makes an unnamed cookie lose its
/// `__Host-` prefix, and with it the browser's refusal of a cookie planted by
/// a sibling subdomain.
pub(crate) fn warn_if_host_prefix_dropped(path: &str, cookie_name_explicit: bool) {
    if path != "/" && !cookie_name_explicit {
        tracing::warn!(
            "SessionConfig: path `{path}` is not `/`, so the cookie loses its `__Host-` prefix; \
             a sibling subdomain can then plant a cookie of the same name (cookie tossing, \
             session fixation). Serve the session from `/` to keep the prefix."
        );
    }
}

/// Whether the builder should emit the "insecure cookie" warning.
///
/// Lifted out of [`SessionConfigBuilder::secure`] so the boolean guard
/// is observable in a unit test without depending on a tracing capture.
fn should_warn_insecure_cookie(secure: bool) -> bool {
    !secure
}

/// Builder for [`SessionConfig`].
///
/// All fields start with production-safe defaults; override only what you need.
///
/// ```rust
/// use axess_core::session::config::SessionConfig;
/// use std::time::Duration;
///
/// let config = SessionConfig::builder()
///     .ttl(Duration::from_secs(7200))  // 2 hours
///     .secure(false)                    // local HTTP dev
///     .build();
/// ```
pub struct SessionConfigBuilder(SessionConfig);

impl SessionConfigBuilder {
    /// Set the session TTL (default: 24 hours).
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.0.ttl = ttl;
        self
    }

    /// Set the cookie name (default: `"__Host-axess.sid"`, or `"axess.sid"`
    /// when `secure` is off or the path is not `/`).
    pub fn cookie_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.0.cookie_name = name.into();
        self.0.cookie_name_explicit = true;
        self
    }

    /// Set the `Secure` flag (default: `true`).
    ///
    /// Set to `false` only for local HTTP development.
    pub fn secure(mut self, secure: bool) -> Self {
        if should_warn_insecure_cookie(secure) {
            tracing::warn!(
                "SessionConfig: Secure cookie flag disabled; session cookies \
                 will be sent over plain HTTP. Do not use in production."
            );
        }
        self.0.secure = secure;
        self
    }

    /// Set the `SameSite` policy (default: `Lax`).
    pub fn same_site(mut self, same_site: SameSite) -> Self {
        self.0.same_site = same_site;
        self
    }

    /// Set the `HttpOnly` flag (default: `true`).
    pub fn http_only(mut self, http_only: bool) -> Self {
        self.0.http_only = http_only;
        self
    }

    /// Set the cookie `Path` attribute (default: `"/"`).
    ///
    /// A path other than `/` makes an unnamed cookie lose its `__Host-`
    /// prefix (a warning says so): the browser then accepts a cookie of the
    /// same name planted from a sibling subdomain. Keep `/` where you can.
    pub fn path(mut self, path: impl Into<Arc<str>>) -> Self {
        self.0.path = path.into();
        warn_if_host_prefix_dropped(&self.0.path, self.0.cookie_name_explicit);
        self
    }

    /// Set the maximum size of serialized custom session data (default: 64 KiB).
    ///
    /// Set to `0` to disable the limit.
    pub fn max_custom_bytes(mut self, max: usize) -> Self {
        self.0.max_custom_bytes = max;
        self
    }

    /// Cap how long an authenticated session may live from its login, however
    /// active it is and however often it steps up (default: 7 days). `None` lifts the cap, leaving the sliding TTL as the
    /// only bound. A cap must be non-zero.
    pub fn max_authenticated_age(mut self, max_age: Option<Duration>) -> Self {
        self.0.max_authenticated_age = max_age;
        self
    }

    /// Cap how long an impersonated session may live, measured from when
    /// the impersonation began (default: 1 hour). `None` lifts the cap. A cap
    /// must be non-zero.
    pub fn max_impersonation_age(mut self, max_age: Option<Duration>) -> Self {
        self.0.max_impersonation_age = max_age;
        self
    }

    /// Consume the builder and return the finished [`SessionConfig`].
    ///
    /// # Panics
    ///
    /// Panics if `ttl` is below one second (the cookie's `Max-Age` counts whole
    /// seconds, so sessions would expire immediately), if
    /// `cookie_name` is empty or not a valid cookie name, if a `__Host-` /
    /// `__Secure-` cookie name prefix is used without `Secure=true` (the
    /// prefix would be silently dropped by browsers and the security promise
    /// lost; better to fail fast at construction time than to ship a
    /// misconfigured cookie), if a `__Host-` name is used with a `Path`
    /// other than `/`, if `SameSite=None` is used without `Secure=true`, or
    /// if the path does not start with `/` or holds `;` or a control
    /// character (it would be written into `Set-Cookie` as given).
    pub fn build(self) -> SessionConfig {
        self.0.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_production_safe_values() {
        let config = SessionConfig::default();
        assert_eq!(config.ttl, Duration::from_secs(86400));
        assert_eq!(config.cookie_name.as_ref(), "__Host-axess.sid");
        assert!(config.secure);
        assert_eq!(config.same_site, SameSite::Lax);
        assert!(config.http_only);
        assert_eq!(config.path.as_ref(), "/");
        // Pin DEFAULT_MAX_CUSTOM_BYTES at exactly 64 KiB.
        // Kills `64 * 1024` → `+` (1088) and `/` (0) mutations.
        assert_eq!(
            config.max_custom_bytes, 65536,
            "DEFAULT_MAX_CUSTOM_BYTES must be 64 * 1024 = 65536"
        );
    }

    #[test]
    fn builder_overrides_defaults() {
        let config = SessionConfig::builder()
            .ttl(Duration::from_secs(7200))
            .cookie_name("custom.sid")
            .secure(false)
            .same_site(SameSite::Strict)
            .http_only(false)
            .path("/app")
            .build();

        assert_eq!(config.ttl, Duration::from_secs(7200));
        assert_eq!(config.cookie_name.as_ref(), "custom.sid");
        assert!(!config.secure);
        assert_eq!(config.same_site, SameSite::Strict);
        assert!(!config.http_only);
        assert_eq!(config.path.as_ref(), "/app");
    }

    #[test]
    fn should_warn_insecure_cookie_only_for_disabled_flag() {
        assert!(should_warn_insecure_cookie(false));
        assert!(!should_warn_insecure_cookie(true));
    }

    #[test]
    fn builder_partial_override_keeps_defaults() {
        let config = SessionConfig::builder()
            .ttl(Duration::from_secs(3600))
            .build();

        assert_eq!(config.ttl, Duration::from_secs(3600));
        // Everything else should be default.
        assert!(config.secure);
        assert_eq!(config.same_site, SameSite::Lax);
        assert!(config.http_only);
    }

    #[test]
    fn unnamed_cookie_is_host_prefixed_only_when_the_prefix_can_hold() {
        assert_eq!(
            SessionConfig::builder().build().cookie_name(),
            "__Host-axess.sid"
        );
        assert_eq!(
            SessionConfig::builder().secure(false).build().cookie_name(),
            "axess.sid"
        );
        assert_eq!(
            SessionConfig::builder().path("/app").build().cookie_name(),
            "axess.sid"
        );
    }

    #[test]
    fn a_chosen_name_is_kept_whatever_secure_says() {
        let c = SessionConfig::builder()
            .cookie_name("axess.sid")
            .secure(true)
            .build();
        assert_eq!(c.cookie_name(), "axess.sid");
    }

    #[test]
    #[should_panic(expected = "SameSite=None")]
    fn same_site_none_needs_secure() {
        let _ = SessionConfig::builder()
            .same_site(SameSite::None)
            .secure(false)
            .build();
    }

    /// Browsers match the prefixes without regard to case, so a name in
    /// another case is held to the same rules.
    #[test]
    #[should_panic(expected = "requires `secure = true`")]
    fn a_host_prefix_in_another_case_needs_secure() {
        let _ = SessionConfig::builder()
            .cookie_name("__HOST-sid")
            .secure(false)
            .build();
    }

    #[test]
    #[should_panic(expected = "requires `secure = true`")]
    fn a_secure_prefix_in_another_case_needs_secure() {
        let _ = SessionConfig::builder()
            .cookie_name("__SECURE-sid")
            .secure(false)
            .build();
    }

    #[test]
    #[should_panic(expected = "requires `path = \"/\"`")]
    fn a_host_prefix_in_another_case_needs_the_root_path() {
        let _ = SessionConfig::builder()
            .cookie_name("__host-sid")
            .path("/app")
            .build();
    }

    #[test]
    fn a_prefixed_name_in_any_case_is_accepted_when_its_rules_hold() {
        let c = SessionConfig::builder().cookie_name("__hOsT-sid").build();
        assert_eq!(c.cookie_name(), "__hOsT-sid");
    }

    #[test]
    fn the_prefix_match_is_by_bytes_and_never_splits_a_character() {
        assert!(!has_prefix_ignoring_case("__Hos\u{e9}-x", "__Host-"));
        assert!(!has_prefix_ignoring_case("__H", "__Host-"));
        assert!(has_prefix_ignoring_case("__HOST-x", "__Host-"));
    }

    #[test]
    fn same_site_none_with_secure_is_accepted() {
        let c = SessionConfig::builder().same_site(SameSite::None).build();
        assert_eq!(c.same_site(), SameSite::None);
    }

    #[test]
    #[should_panic(expected = "not valid in a cookie name")]
    fn cookie_name_must_be_a_token() {
        let _ = SessionConfig::builder().cookie_name("a b").build();
    }

    /// A path that carries another attribute, a control character or no
    /// leading slash would be written into `Set-Cookie` as given.
    #[test]
    fn a_path_that_could_inject_cookie_attributes_is_refused() {
        for bad in [
            "/; Domain=example.com; SameSite=None",
            "/a;b",
            "app",
            "",
            "/a\r\nSet-Cookie: x=1",
            "/a\tb",
            "/\u{7f}",
            "/caf\u{e9}",
        ] {
            let refused = std::panic::catch_unwind(|| {
                SessionConfig::builder()
                    .path(bad)
                    .cookie_name("axess.sid")
                    .build()
            });
            assert!(refused.is_err(), "path {bad:?} was accepted");
        }
        for good in ["/", "/app", "/app/v1/x-y_z"] {
            let config = SessionConfig::builder().path(good).build();
            assert_eq!(config.path(), good);
        }
    }
}
