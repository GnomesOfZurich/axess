//! The host a request names, and the route parameters axum hands its
//! handler, read one way for every axess reader.
//!
//! [`RequestHost`] is the one host normaliser: the CSRF origin guards, the
//! device-key origins and the login limit's tenant function all read a
//! request's host through it, so two readers cannot disagree on which host a
//! request names. Route parameters reach adopter code only as axum's own
//! `RawPathParams` lists them, the values the handler's `Path` receives.

use std::convert::Infallible;

use axum::extract::{FromRequestParts, OptionalFromRequestParts, RawPathParams};
use axum::http::request::Parts;
use axum::http::uri::Scheme;
use axum::http::{HeaderMap, Uri, header};

/// The host a request names, read and normalised one way for every reader:
/// the CSRF origin guards, the device-key origins (configured ones once,
/// when the configuration is built; an origin function's through
/// `KeyOrigin`), and the login limit's tenant function.
///
/// `Option<RequestHost>` is an extractor at any level, under any edge and
/// outside the stack: it reads the head alone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RequestHost {
    name: Box<str>,
    port: Option<u16>,
}

impl RequestHost {
    /// [`from_target`](Self::from_target) over the head's URI and headers.
    pub fn of(head: &Parts) -> Option<Self> {
        Self::from_target(&head.uri, &head.headers)
    }

    /// The host of a request target and its headers: the target's authority
    /// (HTTP/2, or an absolute-form HTTP/1.1 target) and the `Host` header,
    /// each through [`parse`](Self::parse). With one of them present, that
    /// one. With both, they must agree, the name and the port with the
    /// target's scheme's default filled in, or the request names no host.
    /// Two `Host` values name no host, and neither does one that does not
    /// parse.
    pub fn from_target(uri: &Uri, headers: &HeaderMap) -> Option<Self> {
        let mut hosts = headers.get_all(header::HOST).iter();
        let host = match (hosts.next(), hosts.next()) {
            (None, _) => None,
            (Some(value), None) => Some(Self::parse(value.to_str().ok()?)?),
            (Some(_), Some(_)) => return None,
        };
        let authority = match uri.authority() {
            Some(authority) => Some(Self::parse(authority.as_str())?),
            None => None,
        };
        match (authority, host) {
            (Some(authority), Some(host)) => {
                let default = uri.scheme().and_then(default_port);
                let agree = authority.name == host.name
                    && authority.port.or(default) == host.port.or(default);
                agree.then_some(authority)
            }
            (Some(one), None) | (None, Some(one)) => Some(one),
            (None, None) => None,
        }
    }

    /// An authority with no user information, path, query, fragment or
    /// whitespace: the host through `url`'s host parser (percent-escapes
    /// decoded, an internationalised name in its ASCII form, lower case,
    /// IPv4 forms canonical, an IPv6 literal bracketed), the port as decimal
    /// digits up to 65535, an empty port as none, as `url` reads it. A
    /// trailing dot is kept.
    pub fn parse(authority: &str) -> Option<Self> {
        if authority.is_empty()
            || authority
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'/' | b'?' | b'#' | b'\\'))
        {
            return None;
        }
        let (host, port) = split_host_port(authority)?;
        let port = match port {
            None | Some("") => None,
            Some(digits) => Some(port_number(digits)?),
        };
        let name: Box<str> = match url::Host::parse(host).ok()? {
            url::Host::Domain(domain) if !domain.is_empty() => domain.into_boxed_str(),
            url::Host::Domain(_) => return None,
            url::Host::Ipv4(ip) => ip.to_string().into_boxed_str(),
            // Written by `url`, whose text differs from the standard
            // library's for an address that holds an IPv4 one.
            host @ url::Host::Ipv6(_) => host.to_string().into_boxed_str(),
        };
        Some(Self { name, port })
    }

    /// The host without its port: `acme.example.com`, `[::1]`,
    /// `192.0.2.1`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The port as the request wrote it; `None` when it wrote none.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// `scheme://name[:port]`, the port left out when it is the scheme's
    /// default: the ASCII serialization of the origin, as `url` writes it.
    pub fn origin(&self, scheme: &Scheme) -> String {
        let scheme = scheme.as_str();
        let port = self
            .port
            .filter(|&port| Some(port) != default_port_of(scheme));
        let port_text = port.map(|port| port.to_string());
        let len = scheme.len()
            + "://".len()
            + self.name.len()
            + port_text.as_ref().map_or(0, |text| 1 + text.len());
        let mut origin = String::with_capacity(len);
        origin.push_str(scheme);
        origin.push_str("://");
        origin.push_str(&self.name);
        if let Some(text) = port_text {
            origin.push(':');
            origin.push_str(&text);
        }
        origin
    }
}

impl<S: Send + Sync> OptionalFromRequestParts<S> for RequestHost {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Option<Self>, Infallible> {
        Ok(Self::of(parts))
    }
}

/// The default port of a scheme a request may carry.
fn default_port(scheme: &Scheme) -> Option<u16> {
    default_port_of(scheme.as_str())
}

fn default_port_of(scheme: &str) -> Option<u16> {
    match scheme {
        "https" | "wss" => Some(443),
        "http" | "ws" => Some(80),
        _ => None,
    }
}

/// The host and the port text of an authority: an IP literal in brackets
/// keeps its colons, any other host ends at its first colon.
fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        let (host, after) = authority.split_at(close + 1);
        return match after {
            "" => Some((host, None)),
            _ => Some((host, Some(after.strip_prefix(':')?))),
        };
    }
    Some(match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    })
}

/// Decimal digits up to 65535, leading zeros allowed.
fn port_number(digits: &str) -> Option<u16> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = digits.trim_start_matches('0');
    if trimmed.len() > 5 {
        return None;
    }
    match trimmed {
        "" => Some(0),
        number => number.parse().ok(),
    }
}

/// The route parameters of a request's match, as axum hands them to the
/// handler's `Path`: read once from axum's `RawPathParams`, in-segment
/// parameters and a nest prefix's included, each percent-decoded. Empty
/// outside a matched route, and for every name when any parameter of the
/// match is not UTF-8, as axum then refuses them all. A name the match
/// holds more than once gives no value ([`only_value`]).
pub(crate) struct RouteParams(Option<RawPathParams>);

impl RouteParams {
    /// The parameters of the head's match.
    pub(crate) async fn read(parts: &mut Parts) -> Self {
        Self(RawPathParams::from_request_parts(parts, &()).await.ok())
    }

    /// The parameters of the match whose request's extensions these are,
    /// read where no request head is at hand. axum's extractor reads them
    /// from the extensions alone and answers at once, so it is polled once,
    /// over a head that holds `extensions` for the call and gives them
    /// back; an answer it did not give at once is taken as no parameters.
    #[cfg(feature = "authz")]
    pub(crate) fn of_extensions(extensions: &mut axum::http::Extensions) -> Self {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let (mut head, ()) = axum::http::Request::new(()).into_parts();
        std::mem::swap(&mut head.extensions, extensions);
        let read = {
            let future = std::pin::pin!(RawPathParams::from_request_parts(&mut head, &()));
            match future.poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(read) => read.ok(),
                Poll::Pending => None,
            }
        };
        std::mem::swap(&mut head.extensions, extensions);
        Self(read)
    }

    /// The value of the parameter `name`, when the match holds it once.
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        only_value(self.0.as_ref(), name)
    }
}

/// The value `params` holds for `name`, when it holds exactly one. A route
/// nested under a prefix that names a parameter alike, or a route that
/// names it twice, holds two values for the name, and a handler may read
/// either (a map keeps the last, a tuple reads both): neither is the
/// value, so the name gives none, as a `require_authz!` gate refuses such
/// a route.
pub(crate) fn only_value<'p>(params: Option<&'p RawPathParams>, name: &str) -> Option<&'p str> {
    let mut values = params?
        .iter()
        .filter(|(key, _)| *key == name)
        .map(|(_, value)| value);
    match (values.next(), values.next()) {
        (Some(value), None) => Some(value),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
