//! The global providers a logout token is matched to: the ones the handler was
//! built with, or the ones a running service holds as the token arrives.

use super::{ProviderEntry, addressed_to};
use crate::federation::oauth::LiveOAuthProviders;
use axess_factors::oauth::OAuthProvider;
use std::collections::HashMap;
use std::sync::Arc;

/// Where the handler finds the global providers.
#[derive(Clone)]
pub(super) enum GlobalProviders {
    /// The ones it was built with, by issuer. Several providers can share an
    /// issuer (one IdP, a client per application); the token's `aud` picks
    /// the one that verifies it.
    Fixed(Arc<HashMap<String, Vec<ProviderEntry>>>),
    /// The ones the service holds now.
    Live(LiveOAuthProviders),
}

impl GlobalProviders {
    /// No global provider: every provider is a tenant's.
    pub(super) fn none() -> Self {
        Self::Fixed(Arc::default())
    }

    /// The `providers` that advertise an issuer and a client id, or `None`
    /// when none does.
    pub(super) fn fixed(providers: &[Arc<dyn OAuthProvider>]) -> Option<Self> {
        let mut by_issuer: HashMap<String, Vec<ProviderEntry>> = HashMap::new();
        for provider in providers {
            let (Some(issuer), Some(client_id)) = (provider.issuer(), provider.client_id()) else {
                continue;
            };
            let entries = by_issuer.entry(issuer.to_string()).or_default();
            // The same issuer AND client id twice cannot be told apart by
            // any token, so the second is ignored rather than allowed to
            // replace the first.
            if let Some(first) = entries.iter().find(|e| e.client_id == client_id) {
                tracing::warn!(
                    first = %first.name,
                    duplicate = %provider.name(),
                    "back-channel logout: two providers share an issuer and a client id; \
                     the first one verifies, the duplicate is ignored"
                );
                continue;
            }
            entries.push(entry(provider, client_id));
        }
        (!by_issuer.is_empty()).then(|| Self::Fixed(Arc::new(by_issuer)))
    }

    /// The provider of issuer `iss` the token with this unverified payload is
    /// addressed to.
    pub(super) fn entry_for(
        &self,
        iss: &str,
        unverified: &serde_json::Value,
    ) -> Option<ProviderEntry> {
        match self {
            Self::Fixed(by_issuer) => by_issuer
                .get(iss)?
                .iter()
                .find(|e| addressed_to(unverified, &e.client_id))
                .cloned(),
            // Two providers of one issuer and client id are the same client
            // at the same IdP: the first by name answers, whatever order the
            // registry lists them in.
            Self::Live(providers) => providers
                .load()
                .values()
                .filter(|p| p.issuer() == Some(iss))
                .filter_map(|p| Some((p, p.client_id()?)))
                .filter(|(_, client_id)| addressed_to(unverified, client_id))
                .min_by(|(a, _), (b, _)| a.name().cmp(b.name()))
                .map(|(provider, client_id)| entry(provider, client_id)),
        }
    }
}

/// The entry of a global `provider`.
fn entry(provider: &Arc<dyn OAuthProvider>, client_id: &str) -> ProviderEntry {
    ProviderEntry {
        client_id: client_id.to_string(),
        name: provider.name().clone(),
        provider: provider.clone(),
        tenant: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::oauth::OAuthRegistrySlot;
    use axess_factors::oauth::MockOAuthProvider;

    /// The registry holds its providers in no order. Of two that a token is
    /// addressed to, the first by name verifies it, and the same one each
    /// time.
    #[test]
    fn of_two_live_providers_the_first_by_name_verifies() {
        let slot = OAuthRegistrySlot::default();
        for name in ["corp-b", "corp-a", "corp-c"] {
            let provider = MockOAuthProvider::new(name)
                .with_issuer("https://idp.example")
                .with_client_id("client");
            slot.add(provider, None);
        }
        let live = GlobalProviders::Live(slot.live());
        let token = serde_json::json!({ "aud": "client" });
        let entry = live.entry_for("https://idp.example", &token);
        assert_eq!(entry.expect("a provider").name.as_ref(), "corp-a");
    }
}
