//! A stored hash is classified by the algorithm, the version and the cost
//! it was made under, before any password is checked against it.

use super::*;

#[test]
fn a_stored_hash_is_classified_by_the_cost_it_was_made_under() {
    let current = Argon2Cost::new(2 * ARGON2_M_COST_KIB, 2, 1).unwrap();
    let earlier = [Argon2Cost::default()];
    let salt = [3u8; PASSWORD_SALT_LEN];
    let at = |cost| hash_password_with_salt_and_cost("pw", &salt, cost);
    assert_eq!(
        classify_password_hash(&at(current), current, &earlier),
        StoredHashCost::Current
    );
    assert_eq!(
        classify_password_hash(&at(Argon2Cost::default()), current, &earlier),
        StoredHashCost::Earlier(Argon2Cost::default())
    );
    let unnamed = Argon2Cost::new(3 * ARGON2_M_COST_KIB, 2, 1).unwrap();
    assert_eq!(
        classify_password_hash(&at(unnamed), current, &earlier),
        StoredHashCost::Unusable
    );
    let params = Params::new(ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST, None).unwrap();
    let argon2i = Argon2::new(Algorithm::Argon2i, Version::V0x13, params.clone())
        .hash_password_with_salt(b"pw", &salt)
        .unwrap()
        .to_string();
    let version_16 = Argon2::new(Algorithm::Argon2id, Version::V0x10, params)
        .hash_password_with_salt(b"pw", &salt)
        .unwrap()
        .to_string();
    for other in [
        argon2i.as_str(),
        version_16.as_str(),
        "not a phc string",
        "",
    ] {
        assert_eq!(
            classify_password_hash(other, Argon2Cost::default(), &[]),
            StoredHashCost::Unusable,
            "{other}"
        );
    }
}
