//! What [`super::SessionValidator::enforce`] does with a session it refuses:
//! a signed-in session is ended through the session layer's ending
//! protocol, and on a handle no layer stands behind its record goes to the
//! validator's own sink, with the cause as the reason. Anything else is
//! refused and ends nothing.

use super::*;
use crate::authn::factor::{FactorKind, FactorStep};
use crate::session::layer::{LayerSessionEnded, SessionHandle, SessionInner};
use crate::session::store::{MemorySessionRegistry, SessionRegistry, SessionRegistryAdapter};
use crate::testing::registry_double::{RegistryDouble, Step};
use std::sync::Mutex;

/// A sink that records what it is told.
#[derive(Default)]
struct Told(Mutex<Vec<LayerSessionEnded>>);

impl Told {
    fn reasons(&self) -> Vec<SessionEndReason> {
        self.0.lock().unwrap().iter().map(|e| e.reason).collect()
    }
}

impl SessionEndAudit for Told {
    fn session_ended<'a>(
        &'a self,
        ended: &'a LayerSessionEnded,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.0.lock().unwrap().push(ended.clone());
        Box::pin(std::future::ready(Ok(())))
    }
}

fn user() -> UserId {
    axess_identity::testing::user("u-ending")
}

fn tenant() -> TenantId {
    axess_identity::testing::tenant("t-ending")
}

fn admin() -> UserId {
    axess_identity::testing::user("admin-ending")
}

fn session() -> AuthSession {
    let inner = SessionInner::detached(Arc::new(axess_rng::SystemRng));
    AuthSession::from_handle(SessionHandle::new(inner))
}

async fn signed_in(tenant: TenantId) -> AuthSession {
    let s = session();
    s.set_authenticated(
        user(),
        tenant,
        axess_clock::testing::MockClock::reference_time(),
    )
    .await;
    s
}

/// An identity store that names `0` as the user's tenant (`None`: it does
/// not know the user).
struct Names(Option<TenantId>);

impl IdentityHandle for Names {
    fn get_user_tenant<'a>(
        &'a self,
        _: &'a UserId,
    ) -> Pin<Box<dyn Future<Output = Result<Option<TenantId>, Unanswered>> + Send + 'a>> {
        Box::pin(std::future::ready(Ok(self.0)))
    }
}

/// A validator over `registry`, with `identity` when given, telling `told`.
fn validator(
    registry: Option<MemorySessionRegistry>,
    identity: Option<Names>,
    told: &Arc<Told>,
) -> SessionValidator {
    SessionValidator {
        registry: registry
            .map(|r| -> Arc<dyn SessionRegistryHandle> { Arc::new(SessionRegistryAdapter(r)) }),
        identity: identity.map(|names| -> Arc<dyn IdentityHandle> { Arc::new(names) }),
        audit: told.clone(),
    }
}

/// A session the registry no longer holds, on a handle no layer stands
/// behind: the validator's own sink is told once, naming the administrator
/// of an impersonation, and the handle is a guest's.
#[tokio::test]
async fn a_revoked_session_is_recorded_once_by_the_validators_own_sink() {
    let told = Arc::new(Told::default());
    let v = validator(Some(MemorySessionRegistry::new()), None, &told);
    let s = signed_in(tenant()).await;
    let key = s.session_key().await;
    assert!(
        s.set_impersonator(admin(), axess_clock::testing::MockClock::reference_time())
            .await
    );

    assert!(!v.enforce(&s).await.unwrap());

    let ended = told.0.lock().unwrap().clone();
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0].reason, SessionEndReason::NotRegistered);
    assert_eq!(ended[0].session_key, key);
    assert_eq!(ended[0].impersonator, Some(admin()));
    assert!(!s.is_authenticated().await);
    assert_ne!(
        s.session_key().await,
        key,
        "the key rotated, as `clear` does"
    );
}

/// The tenant check's ending has a reason of its own: for a user the store
/// names another tenant for, and for a user it no longer knows.
#[tokio::test]
async fn the_tenant_checks_ending_is_recorded_as_tenant_not_confirmed() {
    let other = axess_identity::testing::tenant("t-other");
    for identity in [Names(Some(other)), Names(None)] {
        let told = Arc::new(Told::default());
        let v = validator(None, Some(identity), &told);
        let s = signed_in(tenant()).await;

        assert!(!v.enforce(&s).await.unwrap());

        assert_eq!(told.reasons(), vec![SessionEndReason::TenantNotConfirmed]);
        assert!(!s.is_authenticated().await);
    }
}

/// Both checks failing are named for the registry.
#[tokio::test]
async fn a_session_neither_check_confirms_is_named_for_the_registry() {
    let told = Arc::new(Told::default());
    let v = validator(Some(MemorySessionRegistry::new()), Some(Names(None)), &told);
    let s = signed_in(tenant()).await;

    assert!(!v.enforce(&s).await.unwrap());

    assert_eq!(told.reasons(), vec![SessionEndReason::NotRegistered]);
}

/// A valid session, a guest and a session in a step-up that has not
/// completed pass through `enforce` with no record and no change.
#[tokio::test]
async fn the_validator_ends_nothing_else() {
    let told = Arc::new(Told::default());
    let registry = MemorySessionRegistry::new();
    let v = validator(Some(registry.clone()), None, &told);

    let valid = signed_in(tenant()).await;
    registry
        .register(
            &user(),
            &valid.session_key().await,
            crate::Admission::immediate(),
        )
        .await
        .unwrap();
    let valid_key = valid.session_key().await;
    assert!(v.enforce(&valid).await.unwrap());
    assert!(valid.is_authenticated().await);
    assert_eq!(valid.session_key().await, valid_key);

    let guest = session();
    let guest_key = guest.session_key().await;
    assert!(!v.enforce(&guest).await.unwrap());
    assert_eq!(
        guest.session_key().await,
        guest_key,
        "a guest is not touched"
    );

    let stepping = signed_in(tenant()).await;
    assert!(
        stepping
            .handle()
            .0
            .write()
            .await
            .data
            .auth_state
            .begin_step_up(vec![FactorStep::Required(FactorKind::Password)])
    );
    let stepping_data = stepping.data().await;
    let stepping_key = stepping.session_key().await;
    assert!(!v.enforce(&stepping).await.unwrap());
    assert_eq!(stepping.session_key().await, stepping_key);
    assert_eq!(
        serde_json::to_value(stepping.data().await).unwrap(),
        serde_json::to_value(stepping_data).unwrap(),
        "a step-up that has not completed is not touched"
    );

    assert!(told.reasons().is_empty());
}

/// A store that does not answer leaves the session unjudged, and unjudged it
/// is not ended: nothing is recorded, the handle keeps its login and its key,
/// and the same session is valid once the store answers.
#[tokio::test]
async fn a_store_that_does_not_answer_ends_no_session() {
    struct Silent;
    impl IdentityHandle for Silent {
        fn get_user_tenant<'a>(
            &'a self,
            _: &'a UserId,
        ) -> Pin<Box<dyn Future<Output = Result<Option<TenantId>, Unanswered>> + Send + 'a>>
        {
            Box::pin(std::future::ready(Err(Unanswered)))
        }
    }

    let told = Arc::new(Told::default());
    let s = signed_in(tenant()).await;
    let key = s.session_key().await;
    let registry = MemorySessionRegistry::new();
    registry
        .register(&user(), &key, crate::Admission::immediate())
        .await
        .unwrap();
    let over = |registry: RegistryDouble, identity: Arc<dyn IdentityHandle>| SessionValidator {
        registry: Some(registry.handle()),
        identity: Some(identity),
        audit: told.clone(),
    };
    let answering = || RegistryDouble::over(registry.clone());
    let failing = || answering().before(|_, _| async { Step::Fail("down") });
    let names = || -> Arc<dyn IdentityHandle> { Arc::new(Names(Some(tenant()))) };

    for v in [
        over(failing(), names()),
        over(answering(), Arc::new(Silent)),
        over(failing(), Arc::new(Silent)),
    ] {
        assert_eq!(v.is_valid(&s).await, Err(SessionUnverified));
        assert_eq!(v.enforce(&s).await, Err(SessionUnverified));
        assert!(s.is_authenticated().await);
        assert_eq!(s.session_key().await, key);
    }
    assert_eq!(told.reasons(), vec![]);
    assert_eq!(over(answering(), names()).enforce(&s).await, Ok(true));

    // What one store refuses is refused, though the other does not answer.
    let other = Names(Some(axess_identity::testing::tenant("t-other")));
    let v = over(failing(), Arc::new(other));
    assert_eq!(v.enforce(&s).await, Ok(false));
    assert_eq!(told.reasons(), vec![SessionEndReason::TenantNotConfirmed]);
}

/// An impersonation is judged by its own entry and by the administrator's.
/// The administrator's ends it, under a reason of its own, only when both
/// entries were read: an entry that could not be read ends nothing, and the
/// session is unverified.
#[tokio::test]
async fn an_impersonation_ends_only_when_both_entries_were_read() {
    use crate::testing::registry_double::{RegistryCall, RegistryDouble, Step};

    let ended = [SessionEndReason::ImpersonationNotRegistered];
    for (unread, admin_stands, answer, reasons) in [
        (None, true, Ok(true), &[][..]),
        (None, false, Ok(false), &ended[..]),
        (Some(admin()), true, Err(SessionUnverified), &[][..]),
        (Some(user()), false, Err(SessionUnverified), &[][..]),
    ] {
        let registry = MemorySessionRegistry::new();
        let s = signed_in(tenant()).await;
        let since = axess_clock::testing::MockClock::reference_time();
        assert!(s.set_impersonator(admin(), since).await);
        let begun = s.impersonation().await.expect("an impersonation");
        let mut entries = vec![(user(), s.session_key().await)];
        if admin_stands {
            entries.push((admin(), begun.registry_anchor(&user())));
        }
        for (who, key) in entries {
            let entered = registry.register(&who, &key, crate::Admission::immediate());
            entered.await.unwrap();
        }
        let told = Arc::new(Told::default());
        let v = SessionValidator {
            registry: Some(
                RegistryDouble::over(registry)
                    .before(move |call, _| async move {
                        match call {
                            RegistryCall::IsValid { user, .. } if Some(user) == unread => {
                                Step::Fail("this entry cannot be read")
                            }
                            _ => Step::Forward,
                        }
                    })
                    .handle(),
            ),
            identity: None,
            audit: told.clone(),
        };

        let case = format!("unread {unread:?}, the administrator's stands: {admin_stands}");
        assert_eq!(v.enforce(&s).await, answer, "{case}");
        assert_eq!(told.reasons(), reasons, "{case}");
        assert_eq!(s.is_authenticated().await, reasons.is_empty(), "{case}");
    }
}
