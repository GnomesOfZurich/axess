//! The revocation of a family headed by a token from before families: the
//! token's row names no family, so it is revoked by its id, and first.

use super::super::test_support::{
    SpyRefreshStore, fixture_tenant, fixture_user, now, store, test_config,
};
use super::*;
use crate::testing::MockRng;

/// A refresh rotates the token after the revocation began. The token is
/// revoked before its family is looked for, so the family revocation finds
/// the token that refresh made.
#[tokio::test]
async fn a_refresh_that_lands_between_the_head_and_its_family_is_revoked_too() {
    let (spy, config, rng) = (SpyRefreshStore::new(), test_config(), MockRng::new(41));
    let (user, tenant) = (fixture_user(), fixture_tenant());
    let request = || IssueRequest {
        user_id: &user,
        tenant_id: &tenant,
        device_info: None,
        device_id: None,
        tenant_provider: None,
    };
    // Issued elsewhere and stored as a release without families stored it.
    let issue = async || {
        issue_refresh_token(request(), &config, &store(), &rng, now())
            .await
            .expect("issued")
            .1
    };
    let mut head = issue().await;
    head.family_id = None;
    spy.store_token(&head).await.expect("stored");
    let mut child = issue().await;
    child.family_id = Some(family_of(&head));
    spy.rotate_before_next_revoke(child.clone());

    revoke_compromised_family(&head, &spy)
        .await
        .expect("the store answers");

    for (name, token) in [("the head", &head), ("its child", &child)] {
        let row = spy.find_token(&token.token_hash).await.expect("a read");
        assert!(row.expect("a row").revoked, "{name} is live");
    }
    assert_eq!(spy.compromises(), 1);
}
