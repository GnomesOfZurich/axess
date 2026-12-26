//! A store of an adopter's own refuses the reserved ids with the guard
//! `IdentityAdmin::create_user` names, reached through the facade alone.

use axess::authn::{IdError, TenantId, UserId, ensure_user_id_not_reserved};

const ORDINARY: &str = "00000000-0000-0000-0000-000000000010";

#[test]
fn the_guard_and_its_error_are_named_by_the_facade() {
    let user = UserId::try_new(ORDINARY).expect("user");
    let tenant = TenantId::try_new(ORDINARY).expect("tenant");

    assert_eq!(ensure_user_id_not_reserved(&user, &tenant), Ok(()));
    assert_eq!(
        ensure_user_id_not_reserved(&UserId::system(), &tenant),
        Err(IdError::Reserved("UserId"))
    );
    assert_eq!(
        ensure_user_id_not_reserved(&user, &TenantId::system()),
        Err(IdError::Reserved("TenantId"))
    );
}
