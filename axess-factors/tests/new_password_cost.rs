#![cfg(feature = "password")]
//! A password a person has just chosen is hashed at the cost the caller
//! names, never at a cost the function picks for itself.

use axess_factors::{
    Argon2Cost, BreachCheckUnavailable, PasswordRules, hash_new_password,
    hash_new_password_checked, password_needs_rehash_for, verify_password,
};

const CHOSEN: &str = "Sample2+andmore";

fn raised() -> Argon2Cost {
    Argon2Cost::new(20 * 1024, 3, 1).expect("a cost above the floor")
}

#[test]
fn a_new_password_is_hashed_at_the_cost_it_is_given() {
    let hash = hash_new_password(CHOSEN, &PasswordRules::default(), raised())
        .expect("the password meets the rules");

    assert!(
        hash.starts_with("$argon2id$v=19$m=20480,t=3,p=1$"),
        "the parameter block names another cost: {hash}"
    );
    assert!(!password_needs_rehash_for(&hash, raised()));
    assert!(verify_password(CHOSEN, &hash).is_ok());
}

#[tokio::test]
async fn a_screened_new_password_is_hashed_at_the_cost_it_is_given() {
    let hash = hash_new_password_checked(
        CHOSEN,
        &PasswordRules::default(),
        raised(),
        None,
        BreachCheckUnavailable::Refuse,
    )
    .await
    .expect("the password meets the rules");

    assert!(
        hash.starts_with("$argon2id$v=19$m=20480,t=3,p=1$"),
        "the parameter block names another cost: {hash}"
    );
}
