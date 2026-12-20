//! What a limiter's key reads with: held by the limiter, never by the key's
//! marker, and typed by the key.

use axum::http::HeaderName;

use super::limiter::{CustomFn, limit_key};
use crate::stack::Level;

/// What a key reads with, which its limiter holds: nothing for most keys,
/// a header's name, a custom key's function, the login limit's body bound
/// and tenant function.
pub(super) trait KeyData {
    /// What the key reads with.
    type Data: Send + Sync + 'static;
}

macro_rules! no_data {
    ($($k:ty),*) => {
        $(impl KeyData for $k {
            type Data = ();
        })*
    };
}

no_data!(
    limit_key::ClientAddress,
    limit_key::Peer,
    limit_key::User,
    limit_key::Tenant,
    limit_key::WorkloadPrincipal
);
#[cfg(feature = "service-secret")]
no_data!(limit_key::ServiceSecretCaller);
#[cfg(feature = "bearer")]
no_data!(limit_key::BearerWorkload);

impl KeyData for limit_key::Header {
    type Data = HeaderName;
}

impl KeyData for limit_key::LoginIdentifier {
    type Data = super::login::LoginLimit;
}

impl<L: Level> KeyData for limit_key::Custom<L> {
    type Data = CustomFn<L>;
}

/// A key's data as its limiter's shared state holds it: typed by the key
/// for every key, so that [`RateLimiter`](super::RateLimiter) has no bound on its key, and read
/// with no match and no downcast.
pub(super) trait Holds<K>: Send + Sync {
    /// The data of key `K`.
    fn data(&self) -> &K::Data
    where
        K: KeyData;
}

/// The one implementation of [`Holds`].
pub(super) struct Held<D>(pub(super) D);

impl<K: KeyData> Holds<K> for Held<K::Data> {
    fn data(&self) -> &K::Data {
        &self.0
    }
}
