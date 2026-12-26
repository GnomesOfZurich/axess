//! A provider discovered from an identity provider at a given address, for
//! adopter test suites that drive the OAuth/OIDC ceremony end-to-end
//! (`oauth` feature).
//!
//! The helpers a test calls after standing an OIDC identity provider up (see
//! `axess_testing::oauth_wiremock`): run discovery against the provider's
//! address and hand back the builder or the built configuration, with stable
//! test values for the client id (`"test-client-id"`), secret
//! (`"test-secret"`) and redirect URI (`"http://localhost:3000/callback"`).

use axess_clock::Clock;
use axess_factors::oauth::{OAuthProviderBuilder, OAuthProviderConfig};
use std::sync::Arc;

/// Run OIDC discovery against the identity provider at `issuer` and return
/// the builder of a provider pointed at it, for a test that adds settings
/// before [`build`](OAuthProviderBuilder::build).
///
/// Installs axess's default rustls crypto provider for the process first
/// ([`install_default_provider`](crate::tls::install_default_provider)),
/// as an application does at start, unless the test installed one, which
/// then stays: the provider's HTTP client runs on the process's provider.
///
/// # Panics
///
/// Panics when discovery fails, since a test has nothing to continue with.
pub async fn oauth_discover_provider(issuer: &str) -> OAuthProviderBuilder {
    // A provider the test installed itself stays.
    let _ = crate::tls::install_default_provider();
    OAuthProviderConfig::discover_screened(
        "test",
        issuer,
        "test-client-id",
        "test-secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .expect("OIDC discovery should succeed")
}

/// [`oauth_discover_provider`], built with no further settings.
///
/// The provider checks ID tokens and paces its key refreshes on the system
/// clock; [`oauth_setup_provider_on`] builds the same on a test's clock.
///
/// # Panics
///
/// Panics when discovery fails or the provider does not build.
pub async fn oauth_setup_provider(issuer: &str) -> OAuthProviderConfig {
    oauth_discover_provider(issuer)
        .await
        .build()
        .expect("a provider with no settings builds")
}

/// [`oauth_setup_provider`] on `clock`: the provider checks ID tokens and
/// paces its key refreshes on the clock the test's world runs on.
///
/// # Panics
///
/// Panics when discovery fails or the provider does not build.
pub async fn oauth_setup_provider_on(issuer: &str, clock: Arc<dyn Clock>) -> OAuthProviderConfig {
    oauth_discover_provider(issuer)
        .await
        .with_clock(clock)
        .build()
        .expect("a provider with no settings builds")
}

/// Whom a [`FinishedLogin`] was begun for, and whose provider it used.
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BegunFor {
    /// No tenant: a user of any tenant completes the login.
    NoTenant,
    /// This tenant, through a provider registered with the service.
    Tenant(crate::authn::ids::TenantId),
    /// This tenant, through the provider it configured itself.
    TenantProvider(crate::authn::ids::TenantId),
}

/// A login whose callback is finished, for [`leave_finished_login`].
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Clone)]
pub struct FinishedLogin<'a> {
    /// The claims the callback brought; `complete_oauth_login` takes these
    /// alone.
    pub claims: &'a axess_factors::oauth::OAuthClaims,
    /// When the callback arrived, on the clock of the service under test.
    pub at: axess_clock::Timestamp,
    /// The issuer the provider is configured with, if it has one: a logout
    /// token finds the login under it.
    pub issuer: Option<&'a str>,
    /// The kind of the provider, which the session's assurance and the audit
    /// row record.
    pub kind: crate::authn::factor::FederatedProvider,
    /// Whom the login was begun for.
    pub begun_for: BegunFor,
}

/// Leave in `session` what `finish_oauth_login` leaves there for `login`: a
/// `complete_oauth_login` with its claims then has a finished login to
/// complete, for a test of the completion that drives no callback.
#[cfg(any(test, feature = "testing"))]
pub async fn leave_finished_login(
    session: &crate::session::extractor::AuthSession,
    login: FinishedLogin<'_>,
) {
    crate::authn::service::oauth_service::leave_finished_for(session, login).await;
}
