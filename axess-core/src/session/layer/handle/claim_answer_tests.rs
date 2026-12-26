//! What a login is told whose record in the session cannot be taken at the
//! moment it completes: a record that is there and cannot be taken is never
//! read as one that is current, which would pass the login without the check of
//! its credentials.

use super::*;
use crate::authn::AuthnError;
use crate::authn::service::AuthnService;
use crate::authn::{AuditContext, RequestAudit};
use crate::session::AuthSession;
use crate::session::data::{LOGIN_FLOW_KEY, SessionData};
use crate::session::id::{SessionId, SessionKey};
use crate::session::layer::swap::StoreError;
use crate::session::store::{ConditionalUpdate, MemorySessionStore, SessionStore};
use crate::testing::fixtures::{test_clock, test_tenant, test_user};
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use crate::testing::mock_random::MockRng;

const TTL: Duration = Duration::from_secs(600);

/// A session store that cannot answer.
struct Down;

impl SwapStore for Down {
    fn load_row<'a>(
        &'a self,
        _: &'a SessionKey,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<SessionData>, StoreError>> + Send + 'a>,
    > {
        Box::pin(async { Err("store unavailable".into()) })
    }
    fn swap_row<'a>(
        &'a self,
        _: &'a SessionKey,
        _: u64,
        _: &'a SessionData,
        _: Duration,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ConditionalUpdate, StoreError>> + Send + 'a>,
    > {
        Box::pin(async { Err("store unavailable".into()) })
    }
}

/// A row with the record of a login whose credentials have since changed.
fn with_a_stale_record() -> SessionData {
    let record = serde_json::json!({
        "started_at": axess_clock::Clock::now(&test_clock()),
        "method": "password",
        "epoch": "of a password replaced since",
    });
    SessionData {
        custom: serde_json::json!({ LOGIN_FLOW_KEY: record }),
        ..SessionData::default()
    }
}

/// What the end of a login says of `loaded`, held by a request over `store`:
/// the claim on the login first, then the check of its record.
async fn checked(
    store: Arc<dyn SwapStore>,
    id: SessionId,
    loaded: SessionData,
) -> Result<bool, AuthnError<crate::testing::mock_authn::MockStoreError>> {
    let session = AuthSession(crate::session::ReadOnlySession(SessionHandle::new(
        SessionInner {
            session: CookieSession::of_id(id),
            data: loaded.clone().into(),
            consume: Some(ConsumeTarget {
                store,
                ttl: TTL,
                loaded: Some(loaded.into()),
            }),
            ..SessionInner::detached(Arc::new(MockRng::new(1)))
        },
    )));
    let user = test_user("u1", "alice");
    let clock = test_clock();
    let service = AuthnService::builder(
        MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant()),
        MockFactorStore::new(),
    )
    .with_clock(clock)
    .build()
    .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let stamp = service.claim_flow(&session, &user.id).await?;
    service
        .flow_still_current(&stamp, &user.id, &user.tenant_id)
        .await
}

async fn store_with(id: &SessionId, row: &SessionData) -> Arc<MemorySessionStore> {
    let store = MemorySessionStore::new();
    store.save(&SessionKey::of(id), row, TTL).await.unwrap();
    Arc::new(store)
}

#[tokio::test]
async fn a_store_that_does_not_answer_is_an_error_of_its_own() {
    let id = SessionId::new(&MockRng::new(1));
    let answer = checked(Arc::new(Down), id, with_a_stale_record()).await;
    assert!(
        matches!(answer, Err(AuthnError::ExternalService(_))),
        "{answer:?}"
    );
}

#[tokio::test]
async fn a_record_of_credentials_since_changed_is_not_current() {
    let id = SessionId::new(&MockRng::new(2));
    let loaded = with_a_stale_record();
    let store = store_with(&id, &loaded).await;
    let answer = checked(store, id, loaded).await;
    assert!(matches!(answer, Ok(false)), "{answer:?}");
}

/// Two requests complete one login: the one that finds the record gone from
/// the row does not go on.
#[tokio::test]
async fn a_login_whose_record_another_request_took_is_refused() {
    let id = SessionId::new(&MockRng::new(3));
    let loaded = with_a_stale_record();
    let taken = SessionData {
        revision: loaded.revision.wrapping_add(1),
        ..SessionData::default()
    };
    let store = store_with(&id, &taken).await;
    let answer = checked(store, id, loaded).await;
    assert!(matches!(answer, Err(AuthnError::NoFlow)), "{answer:?}");
}

/// Every login leaves its record as it begins, so one without is not let
/// through.
#[tokio::test]
async fn a_session_without_a_record_is_not_current() {
    let id = SessionId::new(&MockRng::new(4));
    let loaded = SessionData::default();
    let store = store_with(&id, &loaded).await;
    let answer = checked(store, id, loaded).await;
    assert!(matches!(answer, Ok(false)), "{answer:?}");
}

/// A session that a check of this request found revoked is ended by the
/// finish, whatever signs in on it after that: no login is claimed on it, so
/// none is answered as signed in and then ended with it.
#[tokio::test]
async fn no_login_is_claimed_on_a_session_this_request_is_to_end() {
    let id = SessionId::new(&MockRng::new(5));
    let clock = test_clock();
    let user = test_user("u1", "alice");
    let now = axess_clock::Clock::now(&clock);
    let mut loaded = SessionData::default();
    loaded
        .auth_state
        .set_authenticated(user.id, user.tenant_id, now);
    let store = store_with(&id, &loaded).await;
    let mut inner = SessionInner {
        session: CookieSession::of_id(id),
        data: loaded.clone().into(),
        consume: Some(ConsumeTarget {
            store: store.clone(),
            ttl: TTL,
            loaded: Some(loaded.clone().into()),
        }),
        ..SessionInner::detached(Arc::new(MockRng::new(1)))
    };
    let reason = crate::session::layer::SessionEndReason::NotRegistered;
    assert!(inner.end_through_layer(reason, None).is_none());

    assert_eq!(inner.claim_login(now).await, claim::Claimed::Refused);

    assert!(inner.owed_ending.is_some(), "the ending is still owed");
    let row = store.load(&SessionKey::of(&id)).await.unwrap().unwrap();
    assert_eq!(LoginClaim::on(&row), None, "no claim is on the row");
}
