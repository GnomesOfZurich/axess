//! A module that imports the whole crate with a glob and names the serde
//! crate beside it, as an adopter's module may: no public item of the crate
//! takes the name of the serde crate, so neither name is ambiguous.
#![cfg(feature = "serde")]

use axess_clock::*;
use serde::Deserialize;
use serde::de::IntoDeserializer;
use serde::de::value::{Error, StrDeserializer};

#[test]
fn a_glob_import_of_the_crate_leaves_the_serde_crate_nameable() {
    let sent: StrDeserializer<'_, Error> = "2026-01-01T00:00:00Z".into_deserializer();
    assert_eq!(
        Timestamp::deserialize(sent),
        Ok(Timestamp::from_utc(2026, 1, 1, 0, 0, 0).expect("a day of the calendar"))
    );
}
