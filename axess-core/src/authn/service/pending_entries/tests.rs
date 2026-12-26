//! What a holder ends when it is dropped on a thread that is in no runtime's
//! context, or while somebody else holds the session.

use super::PendingEntries;
use crate::authn::ids::{TenantId, UserId};
use crate::session::UnrecordedSessionEnds;
use crate::session::id::SessionKey;
use crate::session::store::SessionRegistry;
use crate::testing::registry_double::RegistryDouble;
use crate::testing::{MockRng, test_session};

/// A holder built inside a runtime and dropped on a plain thread ends what
/// it owes on the runtime it was built in: the drop has no runtime of its
/// own to spawn on.
#[test]
fn a_holder_dropped_outside_a_runtime_ends_its_entries_on_the_runtime_it_was_built_in() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let registry = RegistryDouble::new();
    let user = UserId::system();
    let anchor = SessionKey::from_bytes([7; 32]);
    let holder = runtime.block_on(async {
        registry
            .inner()
            .register(&user, &anchor, crate::Admission::immediate())
            .await
            .expect("registered");
        let mut holder = PendingEntries::new(Some(registry.clone().handle()));
        holder.owe(user, anchor);
        holder
    });

    std::thread::spawn(move || drop(holder))
        .join()
        .expect("the thread ran");

    let ended = runtime.block_on(axess_testing::stall::eventually(|| {
        let registry = registry.clone();
        async move {
            !registry
                .inner()
                .is_valid(&user, &anchor)
                .await
                .expect("an answer")
        }
    }));
    assert!(
        ended,
        "the entry outlived the holder dropped outside a runtime"
    );
}

/// A session somebody reads as its sign-in is dropped cannot become a guest's
/// there and then: it does so as soon as they are done.
#[tokio::test]
async fn a_session_in_use_as_its_sign_in_is_dropped_becomes_a_guest_after() {
    let session = test_session();
    let (user, tenant) = (UserId::system(), TenantId::new(&MockRng::new(3)));
    session
        .set_authenticated(user, tenant, axess_clock::Timestamp::UNIX_EPOCH)
        .await;
    let mut holder = PendingEntries::new(None);
    let audit = UnrecordedSessionEnds::insecure();
    holder.owe_session(&session, None, audit).await;

    let in_use = session.handle().0.read().await;
    drop(holder);
    assert!(in_use.data.auth_state.is_authenticated());
    drop(in_use);

    let guest = || async { !session.is_authenticated().await };
    assert!(axess_testing::stall::eventually(guest).await);
}
