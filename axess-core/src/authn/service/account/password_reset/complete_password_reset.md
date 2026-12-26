# Example

```
use axess_core::authn::{AuthnService, FactorOutcome};
use std::time::Duration;
# use axess_core::authn::{AuditContext, RequestAudit};
# use axess_core::{InMemoryBackend, testing::{MockClock, test_session}};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let clock = MockClock::at_reference();
# let store = InMemoryBackend::new()
#     .with_clock(clock.clone())
#     .with_default_tenant("acme", "Acme Inc.")
#     .with_user_password("alice", "acme", "Forgotten-1");
# let service = AuthnService::builder_from_backend(store)
#     .with_clock(clock)
#     .build()
#     .with_audit_context(RequestAudit::for_test(AuditContext::default()));
# let alice = axess_identity::testing::user("alice");
# let session = test_session();
let ttl = Duration::from_secs(900);
# let mut mailed = None;
if let Some(token) = service.begin_password_reset("alice", "acme", ttl).await? {
    // Mail the token in a link.
#     mailed = Some(token);
}
// Answer the same page either way: `None` is no account by that name, one
// that is not active, or one that asked a moment ago.

// The page behind the link asks for the new password.
# let token = mailed.ok_or("a token was mailed")?;
assert!(service.complete_password_reset(&alice, &token, "New-password-1").await?);
// The link works once.
assert!(!service.complete_password_reset(&alice, &token, "New-password-2").await?);

let login = service.login_with_password("alice", "acme", "New-password-1", &session).await?;
assert!(matches!(login, FactorOutcome::Authenticated));
assert!(session.is_authenticated().await);
# Ok(())
# }
```
