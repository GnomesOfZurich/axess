//! On-behalf-of (OBO) access: axess calls a downstream service as a user.
//!
//! The token it obtains identifies the user, not axess. For axess proving
//! its own identity, see [`crate::workload`].
//!
#![cfg_attr(feature = "delegated-stored", doc = "- [`stored`]:")]
#![cfg_attr(not(feature = "delegated-stored"), doc = "- `stored`:")]
//!   the user grants long-lived access once, through an OAuth
//!   `authorization_code` grant with PKCE (RFC 6749 §4.1). axess stores the
//!   refresh token and mints access tokens from it on demand. Use it for
//!   integrations the user consents to and can revoke at the provider:
//!   mail, calendar, CRM.
#![cfg_attr(feature = "delegated-exchange", doc = "- [`exchange`]:")]
#![cfg_attr(not(feature = "delegated-exchange"), doc = "- `exchange`:")]
//!   RFC 8693 token exchange per request, with nothing stored. axess sends
//!   the user's current token as the `subject_token` and receives a token
//!   scoped to the downstream service. Use it mid-request, to call a
//!   service as the user without consent screens or secrets at rest.
//!
//! Both return an access token. Each module documents its own flow.

#[cfg(any(feature = "delegated-stored", feature = "delegated-exchange"))]
pub mod error;

#[cfg(any(feature = "delegated-stored", feature = "delegated-exchange"))]
mod body;

#[cfg(feature = "delegated-stored")]
pub mod stored;

#[cfg(feature = "delegated-exchange")]
pub mod exchange;
