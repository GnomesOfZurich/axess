//! The registry of refresh locks forgets the locks nobody holds and never
//! one that is in use.

use super::*;

/// The key of one user of a provider no other test names.
fn key(user: u64) -> RefreshKey {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&user.to_be_bytes());
    (
        TenantId::from_bytes([76; 16]),
        UserId::from_bytes(id),
        "lock-registry".to_string(),
    )
}

/// With more locks held than the threshold, the next caller still drops the
/// one nobody holds, so the registry does not grow with every user ever
/// refreshed. The held ones stay: a second caller for the same credential
/// gets the same lock, or two refreshes would redeem one refresh token.
#[test]
fn a_full_registry_drops_an_idle_lock_and_keeps_every_lock_in_use() {
    let held = u64::try_from(REFRESH_LOCK_PRUNE_THRESHOLD).expect("fits") + 1;
    let busy: Vec<_> = (0..held).map(|user| refresh_lock(key(user))).collect();
    let idle = Arc::downgrade(&refresh_lock(key(held)));

    let next = refresh_lock(key(held + 1));

    assert!(idle.upgrade().is_none(), "an idle lock was kept");
    for (user, lock) in (0..held).zip(&busy) {
        assert!(
            Arc::ptr_eq(lock, &refresh_lock(key(user))),
            "user {user}: a lock in use was replaced"
        );
    }
    drop(next);
}
