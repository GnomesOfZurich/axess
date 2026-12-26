//! The strict reader: the grammar of RFC 3339, section 5.6, and nothing
//! else.

use crate::error::TimeError;
use crate::sample::Generator;
use crate::timestamp::Timestamp;

/// 2026-01-01T00:00:00Z as Unix seconds.
const R: i64 = 1_767_225_600;

fn strict(text: &str) -> Result<(i64, u32), TimeError> {
    Timestamp::parse_rfc3339_strict(text).map(|at| (at.unix_seconds(), at.subsec_nanos()))
}

#[test]
fn the_forms_rfc_3339_defines_are_read() {
    let cases = [
        ("2026-01-01T00:00:00Z", R, 0),
        ("2026-01-01t00:00:00z", R, 0),
        ("2026-01-01T00:00:00+00:00", R, 0),
        ("2026-01-01T00:00:00-00:00", R, 0),
        ("2026-01-01T01:00:00+01:00", R, 0),
        ("2025-12-31T19:30:00-04:30", R, 0),
        ("2026-01-01T23:59:00+23:59", R, 0),
        ("2025-12-31T00:01:00-23:59", R, 0),
        ("2026-01-01T00:00:00.5Z", R, 500_000_000),
        ("2026-01-01T00:00:00.000Z", R, 0),
        ("2026-01-01T00:00:00.123456789Z", R, 123_456_789),
        ("2026-01-01T00:00:00.000000001+00:00", R, 1),
        ("1970-01-01T00:00:00Z", 0, 0),
        ("0000-01-01T00:00:00Z", -62_167_219_200, 0),
        (
            "9999-12-31T23:59:59.999999999Z",
            253_402_300_799,
            999_999_999,
        ),
        ("2024-02-29T12:00:00Z", 1_709_208_000, 0),
    ];
    for (text, secs, nanos) in cases {
        assert_eq!(strict(text), Ok((secs, nanos)), "{text}");
    }
}

#[test]
fn every_lenient_form_is_refused() {
    let cases = [
        // White space anywhere.
        (" 2026-01-01T00:00:00Z", TimeError::Invalid),
        ("2026-01-01T00:00:00Z ", TimeError::TrailingText),
        ("\t2026-01-01T00:00:00Z", TimeError::Invalid),
        ("2026 -01-01T00:00:00Z", TimeError::Invalid),
        ("2026-01-01T00 :00:00Z", TimeError::Invalid),
        ("2026-01-01T 00:00:00Z", TimeError::Invalid),
        ("2026-01-01T00:00:00 Z", TimeError::Invalid),
        ("2026-01-01T00:00:00 +00:00", TimeError::Invalid),
        // `UTC` for the offset.
        ("2026-01-01T00:00:00UTC", TimeError::Invalid),
        ("2026-01-01T00:00:00utc", TimeError::Invalid),
        ("2026-01-01T00:00:00 UTC", TimeError::Invalid),
        // A space for the `T`.
        ("2026-01-01 00:00:00Z", TimeError::Invalid),
        // The minus sign U+2212.
        ("2025-12-31T19:30:00\u{2212}04:30", TimeError::Invalid),
        // An offset without its colon, or with more than one.
        ("2026-01-01T00:00:00+0000", TimeError::Invalid),
        ("2026-01-01T05:45:00+0545", TimeError::Invalid),
        ("2026-01-01T05:45:00+05 45", TimeError::Invalid),
        ("2026-01-01T05:45:00+05::45", TimeError::Invalid),
        // Fields of one digit.
        ("2026-1-01T00:00:00Z", TimeError::Invalid),
        ("2026-01-1T00:00:00Z", TimeError::Invalid),
        ("2026-01-01T0:00:00Z", TimeError::Invalid),
        ("2026-01-01T00:0:00Z", TimeError::Invalid),
        ("2026-01-01T00:00:0Z", TimeError::Invalid),
        ("2026-1-1T0:0:0Z", TimeError::Invalid),
        // Years of other than four digits, and signed years.
        ("26-01-01T00:00:00Z", TimeError::Invalid),
        ("026-01-01T00:00:00Z", TimeError::Invalid),
        ("+2026-01-01T00:00:00Z", TimeError::Invalid),
        ("+002026-01-01T00:00:00Z", TimeError::Invalid),
        ("-0001-12-31T23:59:59Z", TimeError::Invalid),
        ("+10000-01-01T00:00:00Z", TimeError::Invalid),
        ("+262142-12-31T23:59:59.999999999Z", TimeError::Invalid),
        // Ten fraction digits and more.
        ("2026-01-01T00:00:00.0000000000Z", TimeError::Invalid),
        ("2026-01-01T00:00:00.1234567899Z", TimeError::Invalid),
        ("2026-01-01T00:00:00.000000000000Z", TimeError::Invalid),
    ];
    for (text, error) in cases {
        assert_eq!(strict(text), Err(error), "{text:?}");
        // Each of them is a form the compatible reader takes.
        assert!(Timestamp::parse_rfc3339(text).is_ok(), "{text:?}");
    }
}

#[test]
fn a_text_that_is_no_reading_is_refused_as_the_compatible_reader_refuses_it() {
    let cases = [
        ("", TimeError::TooShort),
        ("2026-01-01", TimeError::TooShort),
        ("2026-01-01T00:00:00", TimeError::TooShort),
        ("2026-01-01T00:00:00.", TimeError::TooShort),
        ("2026-01-01T00:00:00+00", TimeError::TooShort),
        ("2026-01-01T00:00:00+00:", TimeError::TooShort),
        ("2026-01-01T00:00:00,5Z", TimeError::Invalid),
        ("2026-01-01T00:00:00.Z", TimeError::Invalid),
        ("2026/01/01T00:00:00Z", TimeError::Invalid),
        ("2026-01-01X00:00:00Z", TimeError::Invalid),
        ("2026-01-01T00:00:00 GMT", TimeError::Invalid),
        ("02026-01-01T00:00:00Z", TimeError::Invalid),
        ("10000-01-01T00:00:00Z", TimeError::Invalid),
        ("2026-01-01T00:00:00Zjunk", TimeError::TrailingText),
        ("2026-01-01T00:00:00+00:00:00", TimeError::TrailingText),
        ("2026-13-01T00:00:00Z", TimeError::OutOfRange),
        ("2026-02-29T00:00:00Z", TimeError::OutOfRange),
        ("2026-01-01T24:00:00Z", TimeError::OutOfRange),
        ("2026-01-01T00:60:00Z", TimeError::OutOfRange),
        ("2026-01-01T00:00:61Z", TimeError::OutOfRange),
        ("2026-01-01T00:00:00+24:00", TimeError::OutOfRange),
        ("2026-01-01T00:00:00+00:60", TimeError::OutOfRange),
    ];
    for (text, error) in cases {
        assert_eq!(strict(text), Err(error), "{text:?}");
        assert_eq!(Timestamp::parse_rfc3339(text), Err(error), "{text:?}");
    }
}

#[test]
fn a_second_of_sixty_is_read_only_at_a_leap_second() {
    // 23:59:60 in UTC on the last day of a month, written in UTC or with
    // an offset that puts the time there.
    let leap = 1_483_228_799;
    for text in [
        "2016-12-31T23:59:60Z",
        "2016-12-31T23:59:60.5Z",
        "2016-12-31T23:59:60+00:00",
        "2017-01-01T00:59:60+01:00",
        "2016-12-31T18:59:60-05:00",
        "2017-01-01T05:29:60+05:30",
    ] {
        assert_eq!(strict(text), Ok((leap, 999_999_999)), "{text}");
        assert_eq!(
            Timestamp::parse_rfc3339_strict(text),
            Timestamp::parse_rfc3339(text),
            "{text}"
        );
    }
    // The end of every month qualifies, not only June and December.
    for text in [
        "2015-06-30T23:59:60Z",
        "2026-01-31T23:59:60Z",
        "2024-02-29T23:59:60Z",
        "2026-02-28T23:59:60Z",
        "2026-04-30T23:59:60Z",
        "9999-12-31T23:59:60Z",
    ] {
        assert!(strict(text).is_ok(), "{text}");
    }
    // Anywhere else a second of 60 is out of its range.
    for text in [
        "2026-01-01T00:00:60Z",
        "2026-01-01T12:34:60Z",
        "2026-01-01T23:59:60Z",
        "2026-01-30T23:59:60Z",
        "2024-02-28T23:59:60Z",
        "2016-12-31T23:58:60Z",
        "2016-12-31T22:59:60Z",
        "2016-12-31T23:59:60+01:00",
        "2017-01-01T00:59:60Z",
        "2017-01-01T00:59:60-01:00",
        "2026-01-01T01:00:60+01:00",
        "2016-12-31T23:59:60.999999999+00:01",
    ] {
        assert_eq!(strict(text), Err(TimeError::OutOfRange), "{text}");
        // The compatible reader holds a second of 60 to the same rule.
        assert_eq!(
            Timestamp::parse_rfc3339(text),
            Err(TimeError::OutOfRange),
            "{text}"
        );
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "hundreds of thousands of generated values are too slow to interpret; the tables of this module cover the same code under Miri"
)]
fn generated_written_texts_are_read_strictly_as_the_compatible_reader_reads_them() {
    let first = Timestamp::from_utc(0, 1, 1, 0, 0, 0).expect("a day of the calendar");
    let last = Timestamp::new(253_402_300_799, 999_999_999).expect("inside the range");
    let mut generator = Generator::new(0x5EED_0006);
    let mut in_years = 0u32;
    for _ in 0..300_000 {
        let reading = generator.timestamp();
        for text in [reading.to_rfc3339(), reading.to_rfc3339_numeric_offset()] {
            let read = Timestamp::parse_rfc3339_strict(&text);
            if (first..=last).contains(&reading) {
                assert_eq!(read, Ok(reading), "{text}");
            } else {
                // A year RFC 3339 cannot write: five digits or a sign.
                assert_eq!(read, Err(TimeError::Invalid), "{text}");
            }
        }
        if (first..=last).contains(&reading) {
            in_years += 1;
        }
    }
    assert!(
        in_years > 100_000,
        "{in_years} readings in the years 0 to 9999"
    );
}
