use crate::timestamp::Timestamp;
use serde::de::value::{Error, I64Deserializer, StrDeserializer, UnitDeserializer};
use serde::de::{Deserializer, IntoDeserializer, Visitor};
use serde::forward_to_deserialize_any;

/// 2026-01-01T00:00:00Z.
fn new_year() -> Timestamp {
    Timestamp::from_utc(2026, 1, 1, 0, 0, 0).expect("a day of the calendar")
}

fn read(text: &str) -> Result<Timestamp, String> {
    let text: StrDeserializer<'_, Error> = text.into_deserializer();
    super::deserialize(text).map_err(|error| error.to_string())
}

/// A value that is present: a string inside a `Some`, as a self-describing
/// format hands an optional field that is set.
struct Present<'a>(&'a str);

impl<'de> Deserializer<'de> for Present<'de> {
    type Error = Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_borrowed_str(self.0)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let text: StrDeserializer<'de, Error> = self.0.into_deserializer();
        visitor.visit_some(text)
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        unit unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier
        ignored_any
    }
}

#[test]
fn a_text_in_the_grammar_of_rfc_3339_is_read() {
    assert_eq!(read("2026-01-01T00:00:00Z"), Ok(new_year()));
    assert_eq!(read("2026-01-01T01:00:00+01:00"), Ok(new_year()));
    assert_eq!(
        read("2016-12-31T23:59:60Z").map(|at| at.unix_seconds()),
        Ok(1_483_228_799)
    );
}

#[test]
fn a_lenient_form_is_refused_with_the_reason() {
    let character = "the text holds a character the format has no place for";
    let range = "the value is outside the range the type holds";
    for (text, reason) in [
        (" 2026-01-01T00:00:00Z", character),
        ("2026-01-01 00:00:00Z", character),
        ("2026-01-01T00:00:00 UTC", character),
        ("2026-01-01T00:00:00+0000", character),
        ("2026-1-1T0:0:0Z", character),
        ("+2026-01-01T00:00:00Z", character),
        ("2026-01-01T00:00:00.0000000000Z", character),
        ("2026-01-01T00:00:60Z", range),
    ] {
        assert_eq!(read(text), Err(reason.to_owned()), "{text:?}");
    }
}

#[test]
fn a_number_is_not_a_reading() {
    let number: I64Deserializer<Error> = 1_767_225_600_i64.into_deserializer();
    assert_eq!(
        super::deserialize(number).map_err(|error| error.to_string()),
        Err(
            "invalid type: integer `1767225600`, expected an RFC 3339 formatted date and time \
             string"
                .to_owned()
        )
    );
}

#[test]
fn an_optional_reading_is_none_when_null_and_read_strictly_when_present() {
    let absent: UnitDeserializer<Error> = ().into_deserializer();
    assert_eq!(super::option::deserialize(absent), Ok(None));
    assert_eq!(
        super::option::deserialize(Present("2026-01-01T00:00:00Z")),
        Ok(Some(new_year()))
    );
    assert_eq!(
        super::option::deserialize(Present("2026-01-01T00:00:00 UTC"))
            .map_err(|error| error.to_string()),
        Err("the text holds a character the format has no place for".to_owned())
    );
}
