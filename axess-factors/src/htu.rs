//! The `htu` comparison of RFC 9449 section 4.3, shared by the device-key
//! app proof and the OAuth DPoP verifier.
//!
//! A proof names the URL it was made for in its `htu` claim, and the server
//! holds the URL of the request it arrived with. RFC 9449 has the server
//! compare the two ignoring the query and the fragment, after the
//! syntax-based and scheme-based normalisation of RFC 3986 (sections 6.2.2
//! and 6.2.3), so that a genuine proof is not refused for its spelling. This
//! module applies the case of the scheme and the host, the default port, an
//! empty path and the case of a percent-escape's hex digits, and nothing
//! more: it decodes no escape, removes no dot segment and maps no Unicode
//! host, because the server routes a request on its path as written.

mod compare;

pub(crate) use compare::htu_names;

#[cfg(test)]
mod tests;
