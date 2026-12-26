//! OAuth/OIDC login ceremony, three-step flow:
//!
//! 1. [`AuthnService::begin_oauth_login`]: generate PKCE / state / nonce,
//!    stash in the session, return the IdP authorization URL.
//! 2. [`RequestAuthnService::finish_oauth_login`]: handle the callback on
//!    the route of the registration the login began with
//!    ([`OAuthCallbackRoute`]), validate state + PKCE + provider issuer,
//!    exchange the code for OIDC claims, mint the claim-binding lock.
//! 3. [`RequestAuthnService::complete_oauth_login`]: verify the claim lock,
//!    enforce the tenant rail, transition the session to Authenticated,
//!    register in the session registry, install the OIDC `sid` mapping for
//!    back-channel logout.
//!
//! Plus the supporting helpers (`is_oauth_expired`, `record_oauth_failure`,
//! `clear_oauth_state`) and the free functions used only by this module
//! (`is_valid_pkce_verifier`, `compute_claim_lock`, and the ceremony's
//! spelling of a DPoP key).
//!
//! [`AuthnService`]: crate::authn::service::AuthnService

mod begin;
mod complete;
mod finish;
mod helpers;
mod jarm;
mod route;
mod state;
mod tenant;

#[cfg(any(test, feature = "testing"))]
pub(crate) use complete::claim_lock::leave_finished_for;
pub use route::OAuthCallbackRoute;
pub(super) use state::CeremonyTenant;
