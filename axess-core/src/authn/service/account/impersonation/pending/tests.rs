//! The entries a dropped impersonation owes are ended when its holder is
//! dropped on a thread that is in no runtime's context.

use super::PendingEntries;
use crate::authn::ids::UserId;
use crate::session::id::SessionKey;
use crate::session::store::SessionRegistry;
use crate::testing::registry_double::RegistryDouble;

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
