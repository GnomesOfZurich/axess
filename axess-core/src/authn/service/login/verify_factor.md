# Example

A login by an HOTP token, whose code changes with each press:

```
use axess_core::authn::{
    AuthMethod, AuthnScope, AuthnService, FactorConfig, FactorCredential, FactorKind,
    FactorOutcome, FactorStore, HotpConfig, LoginOutcome, ZeroizedString,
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

let token = HotpConfig {
    // The secret the token was made with, in base32.
    secret: ZeroizedString::new("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").into(),
    counter: 0,
    ..HotpConfig::default()
};
factors.save_factor(&scope, FactorConfig::Hotp(token)).await?;
let method = AuthMethod::sequential("token", vec![FactorKind::Hotp], scope.clone());
factors.save_method(&scope, method).await?;

let service = AuthnService::builder(identity, factors)
#     .with_clock(clock)
#     .allow_plaintext_factor_secrets()
    .build()
    .with_audit_context(audit);
let login = service.begin_login("alice", "acme", &session).await?;
assert!(matches!(login, LoginOutcome::FactorRequired(FactorKind::Hotp)));
let first = FactorCredential::OtpCode("755224".into());
let outcome = service.verify_factor(&first, &session).await?;
assert!(matches!(outcome, FactorOutcome::Authenticated));
assert!(session.is_authenticated().await);

// The counter moved past the code, so nobody signs in with it again.
let replay = test_session();
let login = service.begin_login("alice", "acme", &replay).await?;
assert!(matches!(login, LoginOutcome::FactorRequired(_)));
let outcome = service.verify_factor(&first, &replay).await?;
assert!(matches!(outcome, FactorOutcome::InvalidCredential));
# Ok(())
# }
```
