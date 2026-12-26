// A gate's context provider is handed the session read only, since a gate
// may stand between the session and CSRF: the request it is given answers
// `session()` with a `ReadOnlySession`, which has no writes, so a provider
// that writes the session through it does not compile.
use std::future::Future;
use std::pin::Pin;

use axess::authz::{ContextRequest, ProviderError, RequestContextProvider};
use cedar_policy::Context;

struct WritesThroughItsRequest;

impl RequestContextProvider for WritesThroughItsRequest {
    fn context_for<'a>(
        &'a self,
        request: &'a ContextRequest<'_>,
    ) -> Pin<Box<dyn Future<Output = Result<Context, ProviderError>> + Send + 'a>> {
        Box::pin(async move {
            request.session().clear().await;
            Ok(Context::empty())
        })
    }
}

fn main() {}
