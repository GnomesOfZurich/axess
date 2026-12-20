//! Orchestrator-side LDAP code: `HealthCheck` impl for
//! [`LdapProviderConfig`]. The verifier itself, the configuration
//! struct, and the mock implementation live in [`axess_factors::ldap`].

use crate::health::{HealthCheck, HealthStatus};
use axess_factors::ldap::{LdapError, LdapProvider, LdapProviderConfig};

impl HealthCheck for LdapProviderConfig {
    /// Connects and unbinds through
    /// [`check_reachable`](LdapProvider::check_reachable), with the transport
    /// settings a login uses (TLS, STARTTLS and the cleartext refusal) and
    /// within the connection timeout. No credential is sent.
    fn check(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = HealthStatus> + Send + '_>> {
        Box::pin(async {
            match self.check_reachable().await {
                Ok(()) => HealthStatus::Healthy,
                Err(LdapError::Timeout) => HealthStatus::Unhealthy(format!(
                    "LDAP connection timeout ({:?})",
                    self.connection_timeout
                )),
                Err(error) => HealthStatus::Unhealthy(error.to_string()),
            }
        })
    }
}

#[cfg(test)]
mod tests;
