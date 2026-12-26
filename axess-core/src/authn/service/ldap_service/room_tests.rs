//! A directory that returns more groups than the session's row holds.

use crate::authn::error::AuthnError;
use crate::authn::event::{AuthEventStatus, AuthEventType};
use crate::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, LdapBindFactorConfig, ZeroizedString,
};
use crate::authn::service::{AuthnService, FactorOutcome};
use crate::authn::store::AuthMethod;
use crate::authn::{AuditContext, RequestAudit};
use crate::session::AuthSession;
use crate::session::data::CustomLimits;
use crate::testing::fixtures::{test_clock, test_tenant, test_user, uid, user_scope};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::test_session;
use axess_factors::ldap::{LdapBindResult, LdapError, LdapProvider};
use axess_testing::mock_tracing::TracingCapture;
use std::{future::Future, pin::Pin};

const DN: &str = "uid=alice,ou=people,dc=example,dc=com";

/// A directory that binds anyone, a member of this many groups.
struct MemberOf(usize);

impl LdapProvider for MemberOf {
    fn verify_bind<'a>(
        &'a self,
        _: &'a str,
        bind_dn: &'a str,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LdapBindResult, LdapError>> + Send + 'a>> {
        Box::pin(async move {
            Ok(LdapBindResult {
                bind_dn: bind_dn.to_owned(),
                groups: vec!["g".repeat(100); self.0],
            })
        })
    }

    fn build_bind_dn(&self, _: &str) -> String {
        DN.to_owned()
    }
}

/// A login of a member of `groups` groups, on a session whose store's row
/// leaves 1,000 bytes beside the custom data: its answer, the session and
/// the identity store.
async fn login(
    groups: usize,
) -> (
    Result<FactorOutcome, AuthnError<crate::testing::mock_authn::MockStoreError>>,
    AuthSession,
    MockIdentityStore,
) {
    const CAP: usize = 500;
    let clock = test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            FactorConfig::LdapBind(LdapBindFactorConfig { bind_dn: None }),
        )
        .with_method(
            &uid("u1"),
            AuthMethod::sequential("ldap", vec![FactorKind::LdapBind], user_scope()),
        );
    let service = AuthnService::builder(identity.clone(), factors)
        .with_clock(clock)
        .with_ldap(MemberOf(groups))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let session = test_session();
    let row = crate::session::data::LIBRARY_ROW_BYTES + CAP + 1_000;
    session.handle().0.write().await.custom_limits =
        CustomLimits::within_row(CAP, Some(row)).expect("the cap fits");
    let begun = service.begin_login("alice", "default", &session).await;
    begun.expect("the login begins");
    let password = FactorCredential::Password(ZeroizedString::new("whatever"));
    let answer = service.verify_factor(&password, &session).await;
    (answer, session, identity)
}

/// The control: nine groups fit, and the session holds them.
#[tokio::test]
async fn groups_the_row_holds_are_kept() {
    let (answer, session, _) = login(9).await;
    assert!(
        matches!(answer, Ok(FactorOutcome::Authenticated)),
        "{answer:?}"
    );
    assert_eq!(session.ldap_groups().await.map(|held| held.len()), Some(9));
}

/// A login whose groups the row cannot hold is refused at the bind, not
/// answered yes and lost when the session is written. It is no wrong
/// password, so no attempt is counted, and the groups are not cut to fit.
#[tokio::test]
async fn groups_the_row_cannot_hold_refuse_the_login() {
    let capture = TracingCapture::install();
    let (answer, session, identity) = login(10).await;
    assert!(
        matches!(answer, Err(AuthnError::ExternalService(_))),
        "{answer:?}"
    );
    assert!(!session.is_authenticated().await);
    assert_eq!(identity.failed_attempts_for("u1"), 0);
    let rows: Vec<_> = identity
        .events()
        .into_iter()
        .filter(|row| row.event_type == AuthEventType::FactorVerified)
        .map(|row| row.event_status)
        .collect();
    assert_eq!(rows, [AuthEventStatus::Failure]);
    // Ten names of 100 bytes behind two each, the list's byte and the field.
    assert!(
        capture.contains_at_level(tracing::Level::ERROR, "size=1033"),
        "{:?}",
        capture.events()
    );
    assert!(capture.contains_at_level(tracing::Level::ERROR, "max=1000"));
}
