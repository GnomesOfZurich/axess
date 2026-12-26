//! The audited provider changes of the global registrations: the global
//! OAuth provider, FIDO2 and LDAP. Each reload writes one `MethodEnabled`
//! row and each removal one `MethodDisabled` row naming the administrator
//! and the factor, with no tenant, and a change whose row cannot be written
//! is undone. The tenant forms are in `provider_reload.rs`; every form goes
//! through the same settling, and these hold the three that had no caller.
//!
//! Run with: `cargo test -p axess-core --features testing,oauth,jwt-aws-lc,fido2,ldap --test provider_reload_audited`

#![cfg(all(feature = "testing", feature = "oauth"))]

use axess_core::testing::fixtures as common;

use axess_clock::testing::MockClock;

use axess_core::authn::AuditContext;
use axess_core::authn::RequestAudit;
use axess_core::authn::event::{AuthEvent, AuthEventStatus, AuthEventType};
use axess_core::authn::factor::{FactorKind, FederatedProvider};
use axess_core::authn::service::{AuthnService, ProviderChangeError, ProviderChangeKind};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::oauth::{OAuthProviderBuilder, OAuthProviderConfig};
use axess_testing::oauth_wiremock::{oauth_generate_rsa_keypair, oauth_mount_oidc_endpoints};
use common::{test_tenant, uid};
use wiremock::MockServer;

/// The rows an administrator's change wrote: one per change, each naming
/// them as the actor and `factor` as the provider, no user and no tenant.
fn assert_rows(rows: &[AuthEvent], factor: &FactorKind) {
    assert_eq!(rows.len(), 2, "one row per change: {rows:?}");
    for (row, event_type) in rows
        .iter()
        .zip([AuthEventType::MethodEnabled, AuthEventType::MethodDisabled])
    {
        assert_eq!(row.event_type, event_type);
        assert_eq!(row.event_status, AuthEventStatus::Success);
        assert_eq!(row.actor_id, Some(uid("admin-1")), "the administrator");
        assert_eq!(row.factor_kind.as_ref(), Some(factor));
        assert!(row.tenant_id.is_none(), "a global provider's row: {row:?}");
        assert!(row.user_id.is_none(), "the subject is the provider");
    }
}

async fn candidate(
    clock: &MockClock,
    server: &MockServer,
) -> Result<OAuthProviderConfig, axess_factors::oauth::OAuthError> {
    axess_core::tls::install_default_provider().expect("the default provider is in force");
    OAuthProviderConfig::discover_screened(
        "sso",
        &server.uri(),
        "client",
        "secret",
        "http://localhost:3000/callback",
        axess_factors::egress::EgressPolicy::screened_allowing_loopback_http(),
    )
    .await
    .map(|b| b.with_clock(std::sync::Arc::new(clock.clone())))
    .and_then(OAuthProviderBuilder::build)
}

#[tokio::test]
async fn a_global_oauth_provider_change_writes_one_row_per_change_naming_the_administrator() {
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");

    let added = request
        .reload_oauth_provider_as(
            &admin,
            "sso",
            FederatedProvider::Custom("sso".into()),
            candidate(&clock, &server),
        )
        .await
        .unwrap();
    assert_eq!(added.kind, ProviderChangeKind::Added);
    assert!(service.has_oauth_providers());
    let removed = request
        .remove_oauth_provider_as(&admin, "sso")
        .await
        .unwrap();
    assert_eq!(removed.kind, ProviderChangeKind::Removed);
    assert!(!service.has_oauth_providers());

    assert_rows(
        &identity.events(),
        &FactorKind::Federated(FederatedProvider::Custom("sso".into())),
    );
}

#[tokio::test]
async fn a_global_oauth_provider_change_whose_row_cannot_be_written_is_undone() {
    let clock = common::test_clock();
    let server = MockServer::start().await;
    let (_, jwk, _) = oauth_generate_rsa_keypair();
    oauth_mount_oidc_endpoints(&server, &jwk).await;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    identity.arm_record_event_failure();

    let refused = request
        .reload_oauth_provider_as(
            &uid("admin-1"),
            "sso",
            FederatedProvider::Custom("sso".into()),
            candidate(&clock, &server),
        )
        .await
        .expect_err("a change nobody can account for does not stand");
    assert!(
        matches!(refused, ProviderChangeError::Audit { .. }),
        "{refused}"
    );
    assert!(!service.has_oauth_providers(), "the reload was undone");
}

#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_fido2_change_writes_one_row_per_change_and_an_unwritten_one_is_undone() {
    let clock = common::test_clock();
    use axess_factors::fido2::MockFido2Provider;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");

    let added = request
        .reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) })
        .await
        .unwrap();
    assert_eq!(added.kind, ProviderChangeKind::Added);
    let removed = request.remove_fido2_as(&admin).await.unwrap();
    assert_eq!(removed.kind, ProviderChangeKind::Removed);
    assert!(!service.has_fido2());
    assert_rows(&identity.events(), &FactorKind::Fido2);

    request
        .reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) })
        .await
        .unwrap();
    identity.arm_record_event_failure();
    let refused = request
        .remove_fido2_as(&admin)
        .await
        .expect_err("a removal nobody can account for does not stand");
    assert!(
        matches!(refused, ProviderChangeError::Audit { .. }),
        "{refused}"
    );
    assert!(service.has_fido2(), "the removal was undone");
}

/// Run `change` until it waits for the audit store, and hand it back.
#[cfg(feature = "fido2")]
async fn until_it_waits<F: std::future::Future>(change: F) -> std::pin::Pin<Box<F>> {
    let mut change = Box::pin(change);
    let answered =
        tokio::time::timeout(std::time::Duration::from_millis(20), change.as_mut()).await;
    assert!(answered.is_err(), "the change waits for its row");
    change
}

#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_change_whose_caller_gives_up_before_its_row_is_written_is_undone() {
    use axess_factors::fido2::MockFido2Provider;
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock)
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");

    identity.arm_record_event_hang();
    drop(
        until_it_waits(
            request.reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) }),
        )
        .await,
    );
    assert!(identity.events().is_empty());
    assert!(!service.has_fido2(), "a reload no row names does not stand");

    identity.disarm_record_event_hang();
    request
        .reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) })
        .await
        .unwrap();
    identity.arm_record_event_hang();
    drop(until_it_waits(request.remove_fido2_as(&admin)).await);
    assert!(service.has_fido2(), "a removal no row names does not stand");
}

/// An audit store that never answers holds up neither the change that waits
/// for its row nor the changes after it.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_change_whose_row_is_never_answered_is_undone_and_the_next_one_goes_on() {
    use axess_core::metrics::MetricSinks;
    use axess_core::testing::RecordingMetrics;
    use axess_factors::fido2::MockFido2Provider;
    use std::sync::Arc;
    let clock = common::test_clock();
    let metrics = Arc::new(RecordingMetrics::default());
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock)
        .with_provider_validation_timeout(std::time::Duration::from_millis(20))
        .with_metrics(MetricSinks::all(metrics.clone()))
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");
    let reload =
        || request.reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) });
    let answer = std::time::Duration::from_secs(5);

    identity.arm_record_event_hang();
    let refused = tokio::time::timeout(answer, reload())
        .await
        .expect("the change answers")
        .expect_err("a change nobody can account for does not stand");
    assert!(
        matches!(refused, ProviderChangeError::Audit { .. }),
        "{refused}"
    );
    assert!(!service.has_fido2(), "the reload was undone");
    let outages = || metrics.count("audit_store_outage");
    assert_eq!(outages(), 1, "the undone change is counted");

    identity.disarm_record_event_hang();
    let next = tokio::time::timeout(answer, reload()).await;
    assert_eq!(
        next.expect("the turn passed on").unwrap().kind,
        ProviderChangeKind::Added
    );
    assert_eq!(outages(), 1, "the recorded one is not");
}

#[cfg(feature = "fido2")]
#[tokio::test]
async fn undoing_one_change_leaves_a_recorded_one_made_beside_it_in_force() {
    use axess_factors::fido2::MockFido2Provider;
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock)
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");

    identity.arm_record_event_hang();
    let abandoned = until_it_waits(
        request.reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) }),
    )
    .await;
    identity.disarm_record_event_hang();
    let recorded =
        request.reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) });
    let (change, ()) = tokio::join!(recorded, async {
        tokio::task::yield_now().await;
        drop(abandoned);
    });
    assert_eq!(change.unwrap().kind, ProviderChangeKind::Added);
    assert_eq!(identity.events().len(), 1);
    assert!(service.has_fido2(), "the recorded change stands");
}

/// A change is undone when its audit row cannot be written, and that takes
/// the store's time to say so. A change another administrator made meanwhile
/// was recorded and answered as made, so it stands.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn an_undone_change_leaves_a_later_one_in_force() {
    use axess_factors::fido2::MockFido2Provider;
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .build();
    let reload = |admin: &'static str| {
        let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
        tokio::spawn(async move {
            request
                .reload_fido2_as(&uid(admin), async {
                    Ok::<_, String>(MockFido2Provider::new())
                })
                .await
        })
    };
    // On this runtime a task runs until it waits, so after these turns each
    // task has come as far as it can.
    async fn settle() {
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
    }

    let gate = identity.hold_next_record_event_then_fail();
    let first = reload("admin-1");
    settle().await;
    assert!(
        service.has_fido2(),
        "the first change is made, not recorded"
    );
    let second = reload("admin-2");
    settle().await;
    gate.add_permits(1);

    let first = first.await.unwrap();
    assert!(
        matches!(first, Err(ProviderChangeError::Audit { .. })),
        "{first:?}"
    );
    second.await.unwrap().expect("the second change was made");
    assert!(
        service.has_fido2(),
        "the second change is recorded and not in force"
    );
}

/// A service without a passkey provider whose audit store hangs.
#[cfg(feature = "fido2")]
fn behind_a_hanging_audit_store(
    timeout: std::time::Duration,
) -> (
    AuthnService<MockIdentityStore, MockFactorStore>,
    MockIdentityStore,
) {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    identity.arm_record_event_hang();
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock)
        .with_provider_validation_timeout(timeout)
        .build();
    (service, identity)
}

/// A caller that goes away before the audit row is written (a request that
/// timed out) leaves no provider in force that no row names.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_change_whose_caller_goes_away_before_its_row_is_written_is_undone() {
    use axess_factors::fido2::MockFido2Provider;
    let (service, identity) = behind_a_hanging_audit_store(std::time::Duration::from_secs(3600));
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let task = tokio::spawn(async move {
        request
            .reload_fido2_as(&uid("admin-1"), async {
                Ok::<_, String>(MockFido2Provider::new())
            })
            .await
    });
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    assert!(service.has_fido2(), "the change is made, not recorded");

    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());

    assert!(
        !service.has_fido2(),
        "the change stands and no row names it"
    );
    assert!(identity.events().is_empty());
}

/// An audit store that does not answer fails the change at the deadline, so
/// it does not hold up the changes after it for good.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_change_behind_an_audit_store_that_hangs_is_undone_at_the_deadline() {
    use axess_factors::fido2::MockFido2Provider;
    let (service, _) = behind_a_hanging_audit_store(std::time::Duration::from_millis(20));
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");
    for _ in 0..2 {
        let change =
            request.reload_fido2_as(&admin, async { Ok::<_, String>(MockFido2Provider::new()) });
        let answer = tokio::time::timeout(std::time::Duration::from_secs(10), change)
            .await
            .expect("the change was not given up at the deadline");
        assert!(
            matches!(answer, Err(ProviderChangeError::Audit { .. })),
            "{answer:?}"
        );
        assert!(!service.has_fido2());
    }
}

#[cfg(feature = "ldap")]
#[tokio::test]
async fn an_ldap_change_writes_one_row_per_change_and_an_unwritten_one_is_undone() {
    let clock = common::test_clock();
    use axess_factors::ldap::MockLdapProvider;
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock.clone())
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");

    let added = request
        .reload_ldap_as(&admin, async {
            Ok::<_, String>(MockLdapProvider::new("{user}@corp"))
        })
        .await
        .unwrap();
    assert_eq!(added.kind, ProviderChangeKind::Added);
    let removed = request.remove_ldap_as(&admin).await.unwrap();
    assert_eq!(removed.kind, ProviderChangeKind::Removed);
    assert!(!service.has_ldap());
    assert_rows(&identity.events(), &FactorKind::LdapBind);

    request
        .reload_ldap_as(&admin, async {
            Ok::<_, String>(MockLdapProvider::new("{user}@corp"))
        })
        .await
        .unwrap();
    identity.arm_record_event_failure();
    let refused = request
        .remove_ldap_as(&admin)
        .await
        .expect_err("a removal nobody can account for does not stand");
    assert!(
        matches!(refused, ProviderChangeError::Audit { .. }),
        "{refused}"
    );
    assert!(service.has_ldap(), "the removal was undone");
}

// ── What a follower applies from its source ──────────────────────────────────

#[cfg(feature = "fido2")]
mod follower {
    use super::*;
    use axess_core::authn::event::{AuthFailureReason, IpSource};
    use axess_core::authn::service::{
        BuiltProvider, PROVIDER_SOURCE_REASON, ProviderEntry, ProviderKey, ProviderSource,
        ProviderSourceError,
    };
    use axess_core::reload::{InProcessCoordinator, ReloadCoordinator, ReloadFuture};
    use std::num::NonZeroUsize;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// A source that lists FIDO2 at a revision the test sets, or nothing.
    /// The revision the source lists FIDO2 at (none: not listed), and how
    /// many times the follower asked it to build.
    struct Fido2Source(Mutex<Option<String>>, std::sync::atomic::AtomicUsize);

    impl Fido2Source {
        fn listing(revision: &str) -> Arc<Self> {
            Arc::new(Self(
                Mutex::new(Some(revision.into())),
                std::sync::atomic::AtomicUsize::new(0),
            ))
        }

        fn builds(&self) -> usize {
            self.1.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl ProviderSource for Fido2Source {
        fn desired(&self) -> ReloadFuture<'_, Result<Vec<ProviderEntry>, ProviderSourceError>> {
            let listed = self.0.lock().unwrap().clone();
            Box::pin(async move {
                Ok(listed
                    .map(|revision| ProviderEntry {
                        key: ProviderKey::Fido2,
                        revision,
                    })
                    .into_iter()
                    .collect())
            })
        }

        fn build<'a>(
            &'a self,
            _: &'a ProviderKey,
        ) -> ReloadFuture<'a, Result<BuiltProvider, ProviderSourceError>> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async {
                Ok(BuiltProvider::Fido2(Arc::new(
                    axess_factors::fido2::MockFido2Provider::new(),
                )))
            })
        }
    }

    async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
        for _ in 0..3_000 {
            if check() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for: {what}");
    }

    fn source_rows(identity: &MockIdentityStore) -> Vec<AuthEvent> {
        identity
            .events()
            .into_iter()
            .filter(|e| e.factor_kind == Some(FactorKind::Fido2))
            .collect()
    }

    /// A change the follower applies is recorded as the source's: one row
    /// per change, no administrator, no client, the reason naming the source.
    #[tokio::test]
    async fn a_change_the_follower_applies_writes_a_row_attributed_to_the_source() {
        let clock = common::test_clock();
        let bus: Arc<InProcessCoordinator> =
            Arc::new(InProcessCoordinator::new(NonZeroUsize::new(16).unwrap()));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant());
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock.clone())
            .with_provider_coordinator(bus.clone())
            .build();
        let source = Fido2Source::listing("r1");
        let capture = axess_testing::mock_tracing::TracingCapture::install();
        let follower = service
            .follow_provider_reloads(source.clone(), Duration::from_secs(3600))
            .await
            .unwrap();
        eventually("the follower installs FIDO2", || service.has_fido2()).await;

        *source.0.lock().unwrap() = None;
        bus.announce("fido2").await.unwrap();
        eventually("the follower withdraws FIDO2", || !service.has_fido2()).await;

        let rows = source_rows(&identity);
        assert_eq!(rows.len(), 2, "{rows:?}");
        for (row, event_type) in rows
            .iter()
            .zip([AuthEventType::MethodEnabled, AuthEventType::MethodDisabled])
        {
            assert_eq!(row.event_type, event_type);
            assert_eq!(row.event_status, AuthEventStatus::Success);
            assert_eq!(row.actor_id, None, "no administrator made it");
            assert_eq!(
                row.error,
                Some(AuthFailureReason::from(PROVIDER_SOURCE_REASON)),
                "the row names the source as the cause"
            );
            assert_eq!(row.ip_source, IpSource::Unknown, "no client made it");
            assert_eq!(row.ip_address, None);
        }
        for cause in ["cause=start", "cause=notice"] {
            assert!(capture.contains(cause), "{cause}: {:?}", capture.events());
        }

        // A dropped follower stops: its task lets go of the source.
        drop(follower);
        eventually("the follower stops", || Arc::strong_count(&source) == 1).await;
    }

    /// Nobody made a follower's change, and its source is what accounts for
    /// it: a store that sheds the row, or keeps none, does not hold back a
    /// rotated secret.
    #[tokio::test]
    async fn a_change_the_follower_applies_stands_when_its_row_is_shed() {
        let (service, identity) = over_a_shedding_audit_store();
        let follower = service
            .follow_provider_reloads(Fido2Source::listing("r1"), Duration::from_secs(3600))
            .await
            .unwrap();
        eventually("the follower installs FIDO2", || service.has_fido2()).await;
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert!(service.has_fido2(), "it stands");
        assert!(identity.events().is_empty());
        drop(follower);
    }

    /// A change the follower cannot record does not stand, and is tried
    /// again at every read that still lists it until its row is written.
    #[tokio::test]
    async fn a_change_the_follower_cannot_record_is_undone_and_retried() {
        let clock = common::test_clock();
        let bus: Arc<InProcessCoordinator> =
            Arc::new(InProcessCoordinator::new(NonZeroUsize::new(16).unwrap()));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant());
        identity.arm_record_event_failure();
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock.clone())
            .with_provider_coordinator(bus.clone())
            .build();
        let source = Fido2Source::listing("r1");
        let follower = service
            .follow_provider_reloads(source.clone(), Duration::from_secs(3600))
            .await
            .unwrap();
        eventually("the start read", || {
            follower.reads(axess_core::authn::service::ReadCause::Start) == 1
        })
        .await;
        // The source lists the same revision still: an undone install does
        // not count as applied, so the next read builds it again.
        bus.announce("fido2").await.unwrap();
        eventually("the next read tries the change again", || {
            source.builds() == 2
        })
        .await;
        // The follower reads one notice at a time and counts a read when it
        // begins, so the second notice read counted means the first is over.
        // The source lists nothing for it, so it changes nothing itself.
        *source.0.lock().unwrap() = None;
        bus.announce("fido2").await.unwrap();
        eventually("the second notice read", || {
            follower.reads(axess_core::authn::service::ReadCause::Notice) == 2
        })
        .await;
        assert_eq!(source.builds(), 2);
        assert!(!service.has_fido2(), "an unrecorded install was undone");
        assert!(source_rows(&identity).is_empty());

        identity.disarm_record_event_failure();
        *source.0.lock().unwrap() = Some("r1".into());
        bus.announce("fido2").await.unwrap();
        eventually("the retry installs FIDO2", || service.has_fido2()).await;
        assert_eq!(source.builds(), 3, "the change was tried again");
        assert_eq!(source_rows(&identity).len(), 1);
    }

    /// A withdrawal the follower cannot record does not stand either: the
    /// provider is put back and the withdrawal is tried again at the next
    /// read, so the provider does not stay installed once the source has
    /// stopped listing it.
    #[tokio::test]
    async fn a_withdrawal_the_follower_cannot_record_is_undone_and_retried() {
        let clock = common::test_clock();
        let bus: Arc<InProcessCoordinator> =
            Arc::new(InProcessCoordinator::new(NonZeroUsize::new(16).unwrap()));
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant());
        let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
            .with_clock(clock.clone())
            .with_provider_coordinator(bus.clone())
            .build();
        let source = Fido2Source::listing("r1");
        let follower = service
            .follow_provider_reloads(source.clone(), Duration::from_secs(3600))
            .await
            .unwrap();
        eventually("the follower installs FIDO2", || service.has_fido2()).await;

        identity.arm_record_event_failure();
        *source.0.lock().unwrap() = None;
        bus.announce("fido2").await.unwrap();
        eventually("the first notice read", || {
            follower.reads(axess_core::authn::service::ReadCause::Notice) == 1
        })
        .await;
        // A read is counted when it begins and the follower reads one notice
        // at a time, so the second read counted means the first is over.
        bus.announce("fido2").await.unwrap();
        eventually("the second notice read", || {
            follower.reads(axess_core::authn::service::ReadCause::Notice) == 2
        })
        .await;
        assert!(service.has_fido2(), "an unrecorded withdrawal was undone");

        identity.disarm_record_event_failure();
        bus.announce("fido2").await.unwrap();
        eventually("the retry withdraws FIDO2", || !service.has_fido2()).await;
        // The rows of the changes made; that of an undo is a failure.
        let mut rows = source_rows(&identity);
        rows.retain(|row| row.event_status == AuthEventStatus::Success);
        assert_eq!(rows.len(), 2, "the install and the withdrawal: {rows:?}");
        assert_eq!(rows[1].event_type, AuthEventType::MethodDisabled);
    }
}

/// Nobody is there to be told of the undo of a change whose caller went away,
/// so its log line names the provider.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn the_line_of_a_change_whose_caller_went_away_names_the_provider() {
    let capture = axess_testing::mock_tracing::TracingCapture::install();
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    identity.arm_record_event_hang();
    let service = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");
    let provider = async { Ok::<_, String>(axess_factors::fido2::MockFido2Provider::new()) };
    {
        let change = request.reload_fido2_as(&admin, provider);
        let mut change = std::pin::pin!(change);
        for _ in 0..50 {
            tokio::select! {
                biased;
                done = &mut change => panic!("the store hangs: {done:?}"),
                () = tokio::task::yield_now() => {}
            }
        }
    }
    assert!(!service.has_fido2(), "undone");
    let events = capture.events();
    let line = events
        .iter()
        .find(|event| event.message.contains("its caller went away"))
        .expect("the undo is logged");
    assert!(line.message.contains("provider=fido2"), "{line:?}");
}

/// A refused change is answered within the validation timeout though the
/// audit store does not take the row of its refusal.
#[cfg(feature = "fido2")]
#[tokio::test(start_paused = true)]
async fn a_refused_change_behind_an_audit_store_that_hangs_is_answered() {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    identity.arm_record_event_hang();
    let service = AuthnService::builder(identity, MockFactorStore::new())
        .with_clock(clock)
        .build();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");
    let removal = request.remove_fido2_as(&admin);
    let answer = tokio::time::timeout(std::time::Duration::from_secs(3600), removal)
        .await
        .expect("answered");
    assert!(
        matches!(answer, Err(ProviderChangeError::Refused(_))),
        "{answer:?}"
    );
}

/// A service without a passkey provider, over an audit store that sheds.
#[cfg(feature = "fido2")]
fn over_a_shedding_audit_store() -> (
    AuthnService<MockIdentityStore, MockFactorStore>,
    MockIdentityStore,
) {
    let clock = common::test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant());
    identity.arm_record_event_shedding();
    let service = AuthnService::builder(identity.clone(), MockFactorStore::new())
        .with_clock(clock)
        .with_provider_coordinator(std::sync::Arc::new(
            axess_core::reload::InProcessCoordinator::new(std::num::NonZeroUsize::MIN),
        ))
        .build();
    (service, identity)
}

/// The row is the point of a call that names an administrator, so a store
/// that sheds it leaves the change unaccounted for, as one that fails does.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_change_whose_row_is_shed_is_undone() {
    let (service, identity) = over_a_shedding_audit_store();
    let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let admin = uid("admin-1");
    let provider = async { Ok::<_, String>(axess_factors::fido2::MockFido2Provider::new()) };
    let answer = request.reload_fido2_as(&admin, provider).await;
    assert!(
        matches!(answer, Err(ProviderChangeError::Audit { .. })),
        "{answer:?}"
    );
    assert!(!service.has_fido2(), "a change no row names stands");
    assert!(identity.events().is_empty());
}

/// The store may have written the row of a change that was then undone, so
/// the undo writes one of its own, which names who, what, and that it does
/// not stand: after a store error, after the deadline, and after the caller
/// went away.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn an_undone_change_has_a_row_that_says_so() {
    use axess_core::authn::event::AuthFailureReason;
    use axess_core::authn::service::PROVIDER_CHANGE_UNDONE_REASON;
    #[derive(Debug, PartialEq)]
    enum End {
        StoreError,
        Deadline,
        CallerGone,
    }
    for end in [End::StoreError, End::Deadline, End::CallerGone] {
        let clock = common::test_clock();
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant());
        let gate = identity.hold_next_record_event_then_fail();
        let mut builder =
            AuthnService::builder(identity.clone(), MockFactorStore::new()).with_clock(clock);
        if end == End::Deadline {
            builder =
                builder.with_provider_validation_timeout(std::time::Duration::from_millis(20));
        }
        let service = builder.build();
        let request = service.with_audit_context(RequestAudit::for_test(AuditContext::default()));
        let change = tokio::spawn(async move {
            let provider =
                async { Ok::<_, String>(axess_factors::fido2::MockFido2Provider::new()) };
            request.reload_fido2_as(&uid("admin-1"), provider).await
        });
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        match end {
            End::StoreError => gate.add_permits(1),
            End::Deadline => {}
            End::CallerGone => change.abort(),
        }
        let answer = change.await;
        assert_eq!(answer.is_err(), end == End::CallerGone, "{end:?}");
        assert!(!service.has_fido2(), "{end:?}: undone");
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }

        let rows = identity.events();
        assert_eq!(rows.len(), 1, "{end:?}: {rows:?}");
        assert_eq!(rows[0].event_type, AuthEventType::MethodEnabled);
        assert_eq!(rows[0].event_status, AuthEventStatus::Failure);
        assert_eq!(rows[0].actor_id, Some(uid("admin-1")));
        assert_eq!(rows[0].factor_kind, Some(FactorKind::Fido2));
        assert_eq!(
            rows[0].error,
            Some(AuthFailureReason::from(PROVIDER_CHANGE_UNDONE_REASON)),
            "{end:?}"
        );
    }
}
