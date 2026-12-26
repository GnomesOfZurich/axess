# Example

A login by a code sent by email:

```
use axess_core::authn::{
    AuthMethod, AuthnScope, AuthnService, EmailOtpConfig, FactorConfig, FactorCredential,
    FactorKind, FactorOutcome, FactorStore, LoginOutcome, PrepareOutcome,
};
# use axess_core::authn::{AuditContext, RequestAudit};
# use axess_core::testing::{
#     MockClock, MockFactorStore, MockIdentityStore, tenant_record_at, test_session, user_record_at,
# };
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (clock, start) = (MockClock::at_reference(), MockClock::reference_time());
# let alice = user_record_at("alice", "acme", start);
# let identity = MockIdentityStore::new()
#     .with_clock(clock.clone())
#     .with_tenant(tenant_record_at("acme", start))
#     .with_user(alice.clone());
# let scope = AuthnScope::User { tenant_id: alice.tenant_id, user_id: alice.id };
# let factors = MockFactorStore::new();
# let audit = RequestAudit::for_test(AuditContext::default());
# let session = test_session();

let address = EmailOtpConfig {
    email: "alice@example.org".into(),
    ..EmailOtpConfig::default()
};
factors.save_factor(&scope, FactorConfig::EmailOtp(address)).await?;
let method = AuthMethod::sequential("email", vec![FactorKind::EmailOtp], scope.clone());
factors.save_method(&scope, method).await?;

let service = AuthnService::builder(identity, factors)
#     .with_clock(clock)
    .build()
    .with_audit_context(audit);
let login = service.begin_login("alice", "acme", &session).await?;
assert!(matches!(login, LoginOutcome::FactorRequired(FactorKind::EmailOtp)));
let PrepareOutcome::SendOtp { code, destination } = service.prepare_factor(&session).await?
else {
    return Err("no code was made".into());
};
// Send `code` to `destination`. The person types it into your form.
assert_eq!(&*destination, "alice@example.org");

let typed = FactorCredential::OtpCode(code.into());
let outcome = service.verify_factor(&typed, &session).await?;
assert!(matches!(outcome, FactorOutcome::Authenticated));
assert!(session.is_authenticated().await);
# Ok(())
# }
```
