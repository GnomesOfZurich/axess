//! How device keys are offered, proven and enforced.

use std::sync::Arc;
use std::time::Duration;

use super::KeyBindingPolicy;
use crate::request_target::RequestHost;
use axum::http::uri::Scheme;

/// A [`DeviceKeyConfig`] setting outside what is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("device key setting `{setting}` {problem}")]
pub struct DeviceKeyConfigError {
    /// The setting's name.
    pub setting: &'static str,
    /// What is wrong with its value.
    pub problem: &'static str,
}

/// The head of a request, as an origin resolver
/// ([`DeviceKeyConfig::with_origin_fn`]) reads it: the URI and the headers,
/// and no extension map, so the origin is a function of what the request
/// names and of state the resolver holds.
#[derive(Debug, Clone, Copy)]
pub struct RequestHead<'a> {
    /// The request's URI; its authority is the host on HTTP/2.
    pub uri: &'a axum::http::Uri,
    /// The request's headers; `Host` names the host on HTTP/1.1.
    pub headers: &'a axum::http::HeaderMap,
}

impl<'a> RequestHead<'a> {
    /// The head of `request`.
    pub fn of<B>(request: &'a axum::http::Request<B>) -> Self {
        Self {
            uri: request.uri(),
            headers: request.headers(),
        }
    }

    /// The host the request names, through axess's one normalisation
    /// ([`RequestHost::from_target`]): the URI's authority and the `Host`
    /// header, which must agree when both are present. The host a request
    /// names is the client's to choose.
    pub fn host(&self) -> Option<RequestHost> {
        RequestHost::from_target(self.uri, self.headers)
    }
}

/// The origin a request's device-key proofs are made for, as an origin
/// function answers it: a scheme and a host as [`RequestHost`] normalises
/// it. Its text is the origin's ASCII serialization, the form an app proof
/// names in `htu`. Only [`https`](Self::https) and [`http`](Self::http)
/// make one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyOrigin {
    text: Box<str>,
    https: bool,
}

impl KeyOrigin {
    /// `host`'s origin under `https`: the port left out when it is 443.
    pub fn https(host: &RequestHost) -> Self {
        Self {
            text: host.origin(&Scheme::HTTPS).into_boxed_str(),
            https: true,
        }
    }

    /// `host`'s origin under `http`, which only a configuration from
    /// [`DeviceKeyConfig::insecure_for_local_development`] accepts.
    pub fn http(host: &RequestHost) -> Self {
        Self {
            text: host.origin(&Scheme::HTTP).into_boxed_str(),
            https: false,
        }
    }

    /// The origin's ASCII serialization.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

/// Answers the origin of a request: what a proof that names its URL must
/// have been made for.
type OriginFn = Arc<dyn Fn(RequestHead<'_>) -> Option<KeyOrigin> + Send + Sync>;

/// A configured origin, read once when the configuration is built.
#[derive(Debug, Clone)]
struct HeldOrigin {
    /// The ASCII serialization, or the text as written when it did not
    /// parse.
    text: Arc<str>,
    /// What a parsed origin holds; `None` for one that did not parse, which
    /// `validate` refuses.
    read: Option<ReadOrigin>,
}

/// A parsed origin's scheme and the spellings a request's host text may
/// take for it.
#[derive(Debug, Clone)]
struct ReadOrigin {
    https: bool,
    spellings: Box<[Box<str>]>,
}

impl HeldOrigin {
    /// `raw` as a scheme, `https` or `http`, and an authority through
    /// [`RequestHost::parse`], held as its ASCII serialization.
    fn read(raw: Arc<str>) -> Self {
        let parsed = raw.split_once("://").and_then(|(scheme, authority)| {
            let scheme = match scheme.to_ascii_lowercase().as_str() {
                "https" => Scheme::HTTPS,
                "http" => Scheme::HTTP,
                _ => return None,
            };
            Some((scheme, RequestHost::parse(authority)?))
        });
        match parsed {
            Some((scheme, host)) => {
                let text = host.origin(&scheme);
                let authority = text
                    .split_once("://")
                    .map_or(text.as_str(), |(_, authority)| authority);
                let https = scheme == Scheme::HTTPS;
                let default = if https { 443 } else { 80 };
                let mut spellings = vec![Box::<str>::from(authority)];
                if host.port().is_none_or(|port| port == default) {
                    spellings.push(format!("{}:{default}", host.name()).into_boxed_str());
                }
                Self {
                    text: Arc::from(text),
                    read: Some(ReadOrigin {
                        https,
                        spellings: spellings.into_boxed_slice(),
                    }),
                }
            }
            None => Self {
                text: raw,
                read: None,
            },
        }
    }

    /// Whether this origin is one the configuration accepts: it parsed, and
    /// its scheme is `https`, or `http` where `secure` is off.
    fn accepted(&self, secure: bool) -> bool {
        self.read.as_ref().is_some_and(|read| read.https || !secure)
    }

    /// Whether `host`, a request's host text, is a spelling of this origin,
    /// compared without regard to ASCII case.
    fn spelled_by(&self, host: &str) -> bool {
        self.read.as_ref().is_some_and(|read| {
            read.spellings
                .iter()
                .any(|spelling| spelling.eq_ignore_ascii_case(host))
        })
    }
}

/// Where the origin of a request comes from.
#[derive(Clone)]
enum OriginSource {
    /// One origin for every request.
    One(HeldOrigin),
    /// The listed origin whose host is the request's.
    Listed(Arc<[HeldOrigin]>),
    /// Whatever the deployment's function answers, and whether an answer
    /// this configuration refuses has been reported yet.
    Resolved(OriginFn, Arc<std::sync::atomic::AtomicBool>),
}

impl std::fmt::Debug for OriginSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::One(origin) => f.debug_tuple("One").field(&origin.text).finish(),
            Self::Listed(origins) => f
                .debug_list()
                .entries(origins.iter().map(|origin| &origin.text))
                .finish(),
            Self::Resolved(..) => f.write_str("Resolved(..)"),
        }
    }
}

/// The host texts a request names: the URI's authority and the `Host`
/// header, as [`RequestHost::from_target`] takes them. Two `Host` values
/// name none.
fn host_texts<'a>(request: &RequestHead<'a>) -> Option<(Option<&'a str>, Option<&'a str>)> {
    let mut hosts = request.headers.get_all(axum::http::header::HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (None, _) => None,
        (Some(value), None) => Some(value.to_str().ok()?),
        (Some(_), Some(_)) => return None,
    };
    let authority = request.uri.authority().map(|authority| authority.as_str());
    Some((authority, host))
}

/// Settings of the device-key service and of the session layer that
/// enforces it. [`new`](Self::new) takes the origin; everything else has a
/// default, and [`validate`](Self::validate) names a value outside its
/// range.
///
/// A deployment served at more than one origin (a host per tenant) lists
/// them ([`with_origins`](Self::with_origins)) or answers them per request
/// ([`with_origin_fn`](Self::with_origin_fn)): the origin of a request is
/// then the one its host is served at.
///
/// What is held to the origin: a proof in the app shape names its URL
/// (`htu`), compared as RFC 9449 section 4.3 says (the scheme's and the
/// host's case, a written default port and the case of a percent-escape do
/// not matter, and the query and fragment are ignored), which must be this
/// origin and the path it was sent to, at the
/// two key paths and on a request that carries a request proof. A proof in
/// the browser shape names no URL in the revision of the draft the wire
/// constants follow, so no claim holds it to an origin; it is bound to its
/// endpoint by the challenge it answers, which the server minted for one
/// session and device. The origin is also what the session description a
/// registration answers with states as its scope.
///
/// | Setting | Default | Accepted |
/// |---|---|---|
/// | policy | [`KeyBindingPolicy::Prefer`] | |
/// | proof lifetime | 10 minutes | 1 minute to 1 hour |
/// | acceptance grace | 30 seconds | at most 5 minutes |
/// | challenge lifetime | 20 minutes | more than proof lifetime plus grace, at most 24 hours |
/// | registration window | 2 minutes | 10 seconds to 15 minutes |
/// | registration path | `/axess/device-key` | an absolute path |
/// | refresh path | `/axess/device-key/refresh` | another absolute path |
/// | refresh initiators | none | hosts, `*.` and a domain, or `*` |
/// | proof cookie name | `__Host-axess_device_proof` | a cookie name, starting with `__Host-` when `Secure` |
#[derive(Debug, Clone)]
pub struct DeviceKeyConfig {
    origin: OriginSource,
    policy: KeyBindingPolicy,
    proof_ttl: Duration,
    acceptance_grace: Duration,
    challenge_ttl: Duration,
    registration_window: Duration,
    registration_path: Arc<str>,
    refresh_path: Arc<str>,
    refresh_initiators: Arc<[Box<str>]>,
    proof_cookie_name: Arc<str>,
    secure: bool,
}

impl DeviceKeyConfig {
    /// Shortest and longest proof lifetime accepted.
    pub const PROOF_TTL_RANGE: (Duration, Duration) =
        (Duration::from_secs(60), Duration::from_secs(3600));
    /// How far apart the clocks of two nodes of one deployment may be: what
    /// clocks kept by a time service differ by, with room. What one node
    /// dated and another reads is held to its span with this much added.
    /// Nodes whose clocks differ by more serve a guest where a proof is
    /// good, and may take a request proof twice.
    pub const NODE_CLOCK_ALLOWANCE: Duration = Duration::from_secs(5);
    /// Longest acceptance grace accepted.
    pub const MAX_ACCEPTANCE_GRACE: Duration = Duration::from_secs(300);
    /// Longest challenge lifetime accepted.
    pub const MAX_CHALLENGE_TTL: Duration = Duration::from_secs(24 * 3600);
    /// Shortest and longest registration window accepted.
    pub const REGISTRATION_WINDOW_RANGE: (Duration, Duration) =
        (Duration::from_secs(10), Duration::from_secs(900));

    /// Settings for a deployment served at `origin`: the scheme and host
    /// (and port, when it is not the default) a proof that names its URL
    /// must have been made for, such as `https://app.example`. No path, no
    /// trailing slash. It is held in its ASCII serialization, as
    /// [`RequestHost`] normalises it (lower case, the default port dropped,
    /// an internationalised name in its punycode form), the form an app
    /// names in its proof's `htu`; one that does not parse is refused by
    /// [`validate`](Self::validate).
    pub fn new(origin: impl Into<Arc<str>>) -> Self {
        Self {
            origin: OriginSource::One(HeldOrigin::read(origin.into())),
            policy: KeyBindingPolicy::default(),
            proof_ttl: Duration::from_secs(600),
            acceptance_grace: Duration::from_secs(30),
            challenge_ttl: Duration::from_secs(1200),
            registration_window: Duration::from_secs(120),
            registration_path: Arc::from("/axess/device-key"),
            refresh_path: Arc::from("/axess/device-key/refresh"),
            refresh_initiators: Arc::from([]),
            proof_cookie_name: Arc::from("__Host-axess_device_proof"),
            secure: true,
        }
    }

    /// [`new`](Self::new) for a development server on plain HTTP: the proof
    /// cookie loses its `__Host-` prefix and its `Secure` attribute (a
    /// browser drops a `Secure` cookie from plain HTTP), and an `http`
    /// origin is accepted. Never use it behind HTTPS.
    ///
    /// Chrome reads the headers of a device-bound session on a TLS
    /// connection alone, `http://localhost` included, so on plain HTTP it
    /// takes no key it is offered and its sessions stay unbound. A client
    /// that signs its own proofs registers as it does over HTTPS. To
    /// develop with a browser's keys, serve TLS and use [`new`](Self::new).
    pub fn insecure_for_local_development(origin: impl Into<Arc<str>>) -> Self {
        Self {
            proof_cookie_name: Arc::from("axess_device_proof"),
            secure: false,
            ..Self::new(origin)
        }
    }

    /// Serve at each of `origins`: the origin of a request, which a proof
    /// that names its URL must have been made for, is the listed origin
    /// whose host is the host the request was sent to. Each origin is held
    /// in its ASCII serialization, as [`new`](Self::new) holds its one, and
    /// a request's host text (its URI's authority and its `Host` header,
    /// which must both name it when both are present) is compared with that
    /// serialization's authority, and with the default port written out,
    /// without regard to ASCII case. A request to a host not listed has no
    /// origin, and the key paths are not answered for it. Replaces the
    /// origin given to [`new`](Self::new).
    pub fn with_origins<I, O>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = O>,
        O: Into<Arc<str>>,
    {
        self.origin = OriginSource::Listed(
            origins
                .into_iter()
                .map(|origin| HeldOrigin::read(origin.into()))
                .collect(),
        );
        self
    }

    /// Answer the origin of each request with `origin`, from its head: the
    /// host and the headers, beside state the function holds. The answer is
    /// a [`KeyOrigin`], made from a [`RequestHost`], so it is normalised
    /// whichever host it names. `None`, or an `http` answer under
    /// a configuration that is not
    /// [`insecure_for_local_development`](Self::insecure_for_local_development),
    /// leaves the request without one, and the key paths are not answered
    /// for it. Answer only origins the deployment serves, at the port it
    /// serves them on: the host a request names is the client's to choose,
    /// and [`RequestHost::name`] drops the port, so compare
    /// [`RequestHost::port`] too:
    ///
    /// ```
    /// use arc_swap::ArcSwap;
    /// use axess_core::device_key::{DeviceKeyConfig, KeyOrigin};
    /// use std::{collections::HashSet, sync::Arc};
    ///
    /// // The hosts served now; whoever adds a tenant's host stores the new set.
    /// let served = HashSet::from(["acme.example.com".to_owned()]);
    /// let served = Arc::new(ArcSwap::from_pointee(served));
    ///
    /// let config = DeviceKeyConfig::new("https://app.example.com");
    /// let config = config.with_origin_fn(move |head| {
    ///     head.host()
    ///         .filter(|host| {
    ///             matches!(host.port(), None | Some(443)) && served.load().contains(host.name())
    ///         })
    ///         .map(|host| KeyOrigin::https(&host))
    /// });
    /// # use axess_core::device_key::RequestHead;
    /// # let origin = |host: &str| {
    /// #     let request = axum::http::Request::builder().header("host", host).body(());
    /// #     request.map(|request| config.origin_for(RequestHead::of(&request)))
    /// # };
    /// # assert_eq!(origin("acme.example.com")?.as_deref(), Some("https://acme.example.com"));
    /// # assert_eq!(origin("acme.example.com:8443")?, None);
    /// # assert_eq!(origin("other.example.com")?, None);
    /// # Ok::<(), axum::http::Error>(())
    /// ```
    pub fn with_origin_fn<F>(mut self, origin: F) -> Self
    where
        F: Fn(RequestHead<'_>) -> Option<KeyOrigin> + Send + Sync + 'static,
    {
        self.origin = OriginSource::Resolved(
            Arc::new(origin),
            Arc::new(std::sync::atomic::AtomicBool::new(false)),
        );
        self
    }

    /// Choose the policy (default [`KeyBindingPolicy::Prefer`]).
    pub fn with_policy(mut self, policy: KeyBindingPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// How long a proof cookie lives in the client: what a copied cookie
    /// store is still worth, against one device-row write per lifetime per
    /// active device.
    ///
    /// A browser signs only so often for a site. Under 3 minutes 30 seconds
    /// (`browser_draft::SHORTEST_STEADY_LIFETIME`) one in steady use runs out
    /// of signatures and its user is a guest until it may sign again, so
    /// [`DeviceKeyService::new`](super::DeviceKeyService::new) warns. Hosts
    /// of one site share the browser's count: add 90 seconds for each further
    /// one a user has open in one browser. An app that signs its own proofs
    /// has no such limit.
    pub fn with_proof_ttl(mut self, ttl: Duration) -> Self {
        self.proof_ttl = ttl;
        self
    }

    /// How long past its expiry the server still accepts a proof cookie, to
    /// cover a request in flight when the client's timer fires.
    pub fn with_acceptance_grace(mut self, grace: Duration) -> Self {
        self.acceptance_grace = grace;
        self
    }

    /// The oldest challenge a proof may answer. It must exceed the proof
    /// lifetime plus the grace, or every routine refresh would find its
    /// challenge expired and take two round trips.
    pub fn with_challenge_ttl(mut self, ttl: Duration) -> Self {
        self.challenge_ttl = ttl;
        self
    }

    /// How long after a login a key registration is offered and accepted,
    /// and how long [`KeyBindingPolicy::Require`] serves a session that is
    /// not bound. The window runs from the time the login completed
    /// (`signed_in_at`); a step-up, an impersonation and an id rotation keep
    /// that time, so none of them reopens or extends the window.
    pub fn with_registration_window(mut self, window: Duration) -> Self {
        self.registration_window = window;
        self
    }

    /// The path a key is registered at.
    pub fn with_registration_path(mut self, path: impl Into<Arc<str>>) -> Self {
        self.registration_path = path.into();
        self
    }

    /// The path a proof is refreshed at.
    pub fn with_refresh_path(mut self, path: impl Into<Arc<str>>) -> Self {
        self.refresh_path = path.into();
        self
    }

    /// Name the other sites whose requests a browser may refresh the proof
    /// for (default none; the application's own origin always may). Without
    /// it, a user who follows a link from another site after the proof ran
    /// out arrives as a guest, though the session is still there. Each entry
    /// is a host (`mail.example.net`), `*.` and a domain for every host under
    /// it and not the domain itself, or `*` for any site; no scheme, port or
    /// path.
    ///
    /// Name only sites you trust with this: a site that can start a refresh
    /// can time its own request, a refresh being slow, and so learn whether
    /// its visitor has a session here. `*` tells every site.
    ///
    /// A browser takes the list over with its next refresh, so a changed one
    /// reaches the browsers already registered within a proof lifetime of
    /// their use.
    pub fn with_refresh_initiators<I, H>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = H>,
        H: AsRef<str>,
    {
        self.refresh_initiators = hosts
            .into_iter()
            .map(|host| {
                let host = host.as_ref();
                refresh_initiator(host).unwrap_or_else(|| host.into())
            })
            .collect();
        self
    }

    /// The proof cookie's name. A suffix naming the device is appended, so
    /// two devices registered in one browser profile keep separate cookies.
    /// The cookie is `Secure` except under
    /// [`insecure_for_local_development`](Self::insecure_for_local_development),
    /// and a `Secure` one's name must start with `__Host-`, in that case, so
    /// no other host of the site can set a cookie under it:
    /// [`validate`](Self::validate) refuses one that does not.
    pub fn with_proof_cookie_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.proof_cookie_name = name.into();
        self
    }

    /// The one origin of a configuration built with [`new`](Self::new), in
    /// its ASCII serialization (the text as written for one that did not
    /// parse), `None` for one that lists origins or resolves them per
    /// request.
    pub fn origin(&self) -> Option<&str> {
        match &self.origin {
            OriginSource::One(origin) => Some(&origin.text),
            OriginSource::Listed(_) | OriginSource::Resolved(..) => None,
        }
    }

    /// The origin of `request`, which a proof that names its URL must have
    /// been made for, `None` when it
    /// has none.
    pub fn origin_for(&self, request: RequestHead<'_>) -> Option<String> {
        match &self.origin {
            OriginSource::One(origin) => Some(origin.text.to_string()),
            OriginSource::Listed(origins) => {
                let (authority, host) = host_texts(&request)?;
                origins
                    .iter()
                    .find(|origin| {
                        origin.accepted(self.secure)
                            && (authority.is_some() || host.is_some())
                            && authority.is_none_or(|text| origin.spelled_by(text))
                            && host.is_none_or(|text| origin.spelled_by(text))
                    })
                    .map(|origin| origin.text.to_string())
            }
            OriginSource::Resolved(resolve, reported) => {
                let origin = resolve(request)?;
                if origin.https || !self.secure {
                    return Some(origin.text.into_string());
                }
                // The function's fault, not the request's: said once.
                if !reported.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::error!(
                        "the device-key origin function answered an http origin under a \
                         configuration that serves https alone; such a request is treated \
                         as one for a host that is not served"
                    );
                }
                None
            }
        }
    }

    /// The policy.
    pub fn policy(&self) -> KeyBindingPolicy {
        self.policy
    }

    /// The proof cookie's lifetime.
    pub fn proof_ttl(&self) -> Duration {
        self.proof_ttl
    }

    /// The acceptance grace.
    pub fn acceptance_grace(&self) -> Duration {
        self.acceptance_grace
    }

    /// The challenge lifetime.
    pub fn challenge_ttl(&self) -> Duration {
        self.challenge_ttl
    }

    /// The registration window.
    pub fn registration_window(&self) -> Duration {
        self.registration_window
    }

    /// The registration path.
    pub fn registration_path(&self) -> &str {
        &self.registration_path
    }

    /// The refresh path.
    pub fn refresh_path(&self) -> &str {
        &self.refresh_path
    }

    /// The other sites whose requests may start a refresh, each in the form
    /// a browser compares it in (the text as written for one that did not
    /// parse).
    pub fn refresh_initiators(&self) -> &[Box<str>] {
        &self.refresh_initiators
    }

    /// The proof cookie's name, before the device suffix.
    pub fn proof_cookie_name(&self) -> &str {
        &self.proof_cookie_name
    }

    /// Whether the proof cookie is sent `Secure`.
    pub fn secure(&self) -> bool {
        self.secure
    }

    /// The URL a registration proof made for `origin` names.
    pub fn registration_url(&self, origin: &str) -> String {
        format!("{origin}{}", self.registration_path)
    }

    /// The URL a refresh proof made for `origin` names.
    pub fn refresh_url(&self, origin: &str) -> String {
        format!("{origin}{}", self.refresh_path)
    }

    /// Check every setting against what is accepted, naming the first that
    /// is not. [`DeviceKeyService::new`](super::DeviceKeyService::new) calls
    /// it, so a service never runs on a refused configuration.
    pub fn validate(&self) -> Result<(), DeviceKeyConfigError> {
        let refuse = |setting, problem| Err(DeviceKeyConfigError { setting, problem });
        let origin_problem = if self.secure {
            "must be https:// and a host, with no path"
        } else {
            "must be https:// or http:// and a host, with no path"
        };
        match &self.origin {
            OriginSource::One(origin) => {
                if !origin.accepted(self.secure) {
                    return refuse("origin", origin_problem);
                }
            }
            OriginSource::Listed(origins) => {
                if origins.is_empty() {
                    return refuse("origins", "must list at least one origin");
                }
                if origins.iter().any(|origin| !origin.accepted(self.secure)) {
                    return refuse("origins", origin_problem);
                }
            }
            OriginSource::Resolved(..) => {}
        }
        if !within(self.proof_ttl, Self::PROOF_TTL_RANGE) {
            return refuse("proof_ttl", "must be between 1 minute and 1 hour");
        }
        if self.acceptance_grace > Self::MAX_ACCEPTANCE_GRACE {
            return refuse("acceptance_grace", "must be at most 5 minutes");
        }
        if self.challenge_ttl <= self.proof_ttl + self.acceptance_grace {
            return refuse(
                "challenge_ttl",
                "must exceed the proof lifetime plus the acceptance grace",
            );
        }
        if self.challenge_ttl > Self::MAX_CHALLENGE_TTL {
            return refuse("challenge_ttl", "must be at most 24 hours");
        }
        if !within(self.registration_window, Self::REGISTRATION_WINDOW_RANGE) {
            return refuse(
                "registration_window",
                "must be between 10 seconds and 15 minutes",
            );
        }
        if !is_plain_path(&self.registration_path) {
            return refuse(
                "registration_path",
                "must be an absolute path of visible ASCII with no `?`, `#`, `\"` or `\\`",
            );
        }
        if !is_plain_path(&self.refresh_path) {
            return refuse(
                "refresh_path",
                "must be an absolute path of visible ASCII with no `?`, `#`, `\"` or `\\`",
            );
        }
        if self.registration_path == self.refresh_path {
            return refuse("refresh_path", "must differ from the registration path");
        }
        if self
            .refresh_initiators
            .iter()
            .any(|host| refresh_initiator(host).is_none())
        {
            return refuse(
                "refresh_initiators",
                "each must be a host with no scheme, port or path, `*.` and a domain, or `*`",
            );
        }
        let name = &*self.proof_cookie_name;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return refuse(
                "proof_cookie_name",
                "must be 1 to 64 letters, digits, `_`, `-` or `.`",
            );
        }
        // A browser that matches cookie prefixes in any case drops a
        // cookie it reads as `__Host-` when it is not `Secure`.
        let host_prefixed_in_any_case = name
            .as_bytes()
            .get(..7)
            .is_some_and(|head| head.eq_ignore_ascii_case(b"__Host-"));
        if host_prefixed_in_any_case && !self.secure {
            return refuse("proof_cookie_name", "a `__Host-` name needs `Secure`");
        }
        // Under any other name, another host of the site could set a cookie
        // the browser sends beside the proof. The prefix counts only in its
        // own case: a browser that matches prefixes case-sensitively gives
        // `__host-` no protection.
        if self.secure && !name.starts_with("__Host-") {
            return refuse(
                "proof_cookie_name",
                "must start with `__Host-`, in that case, when the cookie is `Secure`",
            );
        }
        Ok(())
    }

    /// Warn when a browser cannot keep up with the proof lifetime. Not a
    /// refusal: an app that signs its own proofs has no quota.
    pub(super) fn warn_of_a_short_lifetime(&self) {
        let shortest = axess_factors::key_proof::browser_draft::SHORTEST_STEADY_LIFETIME;
        if self.policy != KeyBindingPolicy::Off && self.proof_ttl < shortest {
            tracing::warn!(
                proof_ttl_secs = self.proof_ttl.as_secs(),
                shortest_steady_secs = shortest.as_secs(),
                "device keys: the proof lifetime is shorter than a browser can keep up with: one in \
                 steady use spends its quota of signatures, and its user is served as a guest until \
                 it may sign again; only apps that sign their own proofs are unaffected"
            );
        }
    }
}

fn within(value: Duration, (low, high): (Duration, Duration)) -> bool {
    (low..=high).contains(&value)
}

/// `entry` as a browser compares it: `*`, or a host in its ASCII
/// serialization, after `*.` for the hosts under a domain. `None` for
/// anything else: a browser gives up the registration over a `*` anywhere
/// but in front, and never matches a scheme, a port, an empty label, or a
/// wildcard before an IP address.
fn refresh_initiator(entry: &str) -> Option<Box<str>> {
    if entry == "*" {
        return Some(entry.into());
    }
    let (wildcard, host) = match entry.strip_prefix("*.") {
        Some(domain) => ("*.", domain),
        None => ("", entry),
    };
    if host.contains(':') && !host.ends_with(']') {
        return None;
    }
    let parsed = RequestHost::parse(host)?;
    let name = parsed.name();
    // Asked of the parsed name: parsing decodes `%2A` and maps U+FF0A to the
    // same `*`, which would name every host where the entry named one.
    if name.contains('*') {
        return None;
    }
    let address = name.starts_with('[') || name.parse::<std::net::Ipv4Addr>().is_ok();
    let empty_label = !address && name.split('.').any(str::is_empty);
    if empty_label || (address && !wildcard.is_empty()) {
        return None;
    }
    Some(format!("{wildcard}{name}").into_boxed_str())
}

/// An absolute path of visible ASCII with no query, fragment, double quote
/// or backslash. The registration path is sent inside a quoted
/// structured-field string, where the last two would need an escape and
/// anything outside visible ASCII is not allowed at all.
fn is_plain_path(path: &str) -> bool {
    path.starts_with('/')
        && path
            .bytes()
            .all(|b| matches!(b, 0x21..=0x7e) && !matches!(b, b'?' | b'#' | b'"' | b'\\'))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod origin_tests;
