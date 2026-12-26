use super::*;

fn loaded() -> HeldData {
    HeldData::from(SessionData {
        revision: 7,
        custom: serde_json::json!({"cart": ["a", "b"]}),
        ..SessionData::default()
    })
}

#[test]
fn a_read_leaves_the_two_one_value() {
    let row = loaded();
    let data = row.clone();
    assert_eq!(data.revision, 7);
    assert!(data.custom.get("cart").is_some());
    assert!(data.shares_with(&row));
}

#[test]
fn a_change_is_not_seen_by_the_other_holder() {
    let row = loaded();
    let mut data = row.clone();
    data.revision = 8;
    data.custom = serde_json::Value::Null;
    assert!(!data.shares_with(&row));
    assert_eq!(row.revision, 7);
    assert_eq!(row.custom, serde_json::json!({"cart": ["a", "b"]}));
    assert_eq!(data.revision, 8);
}

#[test]
fn a_nested_change_is_not_seen_by_the_other_holder() {
    let row = loaded();
    let mut data = row.clone();
    data.custom["cart"][0] = serde_json::json!("c");
    assert_eq!(row.custom, serde_json::json!({"cart": ["a", "b"]}));
    assert_eq!(data.custom, serde_json::json!({"cart": ["c", "b"]}));
}

#[test]
fn taking_the_data_out_leaves_the_other_holder_its_own() {
    let row = loaded();
    let mut taken = row.clone().into_inner();
    taken.revision = 9;
    assert_eq!(row.revision, 7);
}

#[test]
fn a_guest_is_the_default_until_it_changes() {
    let row = HeldData::default();
    let mut data = row.clone();
    assert!(data.auth_state.is_guest());
    assert!(data.shares_with(&row));
    data.revision = 1;
    assert!(!data.shares_with(&row));
    assert_eq!(row.revision, 0);
    assert_eq!(HeldData::default().into_inner().revision, 0);
}
