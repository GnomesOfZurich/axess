```
# #[cfg(not(feature = "testing"))]
# fn main() {}
# #[cfg(feature = "testing")]
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# use axess_core::authn::{AuditContext, AuthnService, RequestAudit};
# use axess_core::testing::test_session;
# use axess_core::{InMemoryBackend, MemorySessionRegistry};
# let backend = InMemoryBackend::new()
#     .with_default_tenant("acme", "Acme Inc.")
#     .with_user_password("alice", "acme", "Sample2+");
# let authn = AuthnService::builder_from_backend(backend.clone())
#     .with_registry(MemorySessionRegistry::new())
#     .build();
# // In a handler: `authn.with_audit_context(audit)`, `audit` its extractor.
# let service = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
# let (laptop, phone) = (test_session(), test_session());
service.login_with_password("alice", "acme", "Sample2+", &laptop).await?;
service.login_with_password("alice", "acme", "Sample2+", &phone).await?;
let alice = phone.user_id().await.ok_or("signed in")?;

let own = phone.session_key().await;
let listed: Vec<(String, bool)> = authn
    .active_sessions(&alice)
    .await?
    .iter()
    .map(|key| (key.to_string(), *key == own))
    .collect();
# let first = laptop.session_key().await;
# assert_eq!(listed, [(first.to_string(), false), (own.to_string(), true)]);
# Ok(())
# }
```
