// The hooks an authorization gate calls are given the session read only,
// since a gate may stand between the session and CSRF: an entity provider
// whose `entities_for`, `cache_discriminator` or `shared_entities_for`
// takes the writable session, as 0.20's did, does not implement the trait.
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axess::authz::{ProviderError, RequestEntityProvider};
use axess::AuthSession;
use cedar_policy::{Entities, EntityUid};

struct WritesForItsEntities;

impl RequestEntityProvider for WritesForItsEntities {
    fn entities_for<'a>(
        &'a self,
        session: &'a AuthSession,
        _: &'a EntityUid,
        _: &'a EntityUid,
        _: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        Box::pin(async move {
            session.clear().await;
            Ok(Entities::empty())
        })
    }
}

struct WritesForItsDiscriminator;

impl RequestEntityProvider for WritesForItsDiscriminator {
    fn entities_for<'a>(
        &'a self,
        _: &'a AuthSession,
        _: &'a EntityUid,
        _: &'a EntityUid,
        _: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        Box::pin(async { Ok(Entities::empty()) })
    }

    fn cache_discriminator<'a>(
        &'a self,
        session: &'a AuthSession,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + 'a>> {
        Box::pin(async move {
            session.clear().await;
            None
        })
    }
}

struct WritesForItsSharedEntities;

impl RequestEntityProvider for WritesForItsSharedEntities {
    fn entities_for<'a>(
        &'a self,
        _: &'a AuthSession,
        _: &'a EntityUid,
        _: &'a EntityUid,
        _: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        Box::pin(async { Ok(Entities::empty()) })
    }

    fn shared_entities_for<'a>(
        &'a self,
        session: &'a AuthSession,
        _: &'a EntityUid,
        _: &'a EntityUid,
        _: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<Entities>, ProviderError>> + Send + 'a>> {
        Box::pin(async move {
            session.clear().await;
            Ok(Arc::new(Entities::empty()))
        })
    }
}

fn main() {}
