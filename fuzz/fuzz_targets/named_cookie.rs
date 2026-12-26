// Fuzz the reader of one cookie of a request,
// `axess_core::session::cookies::extract_named_cookie`, and the reader of
// the device cookie's entries, `PresentedDevice::parse_all`.
//
// Invariant: the cookie reader answers a value exactly when every value the
// request's `Cookie` fields give that name, within the bound, is that one
// value: a second, different value is no cookie, whichever comes first, and
// a pair of another name, a malformed one and one over the bound change
// nothing, wherever they stand. The device reader answers the first entry of
// each device among the first eight, and the entries it answers, written
// again, read as themselves.
//
// The input's lines are the `Cookie` fields of one request.
#![no_main]

use axess_core::device::proof::{MAX_DEVICE_COOKIE_ENTRIES, PresentedDevice, cookie_value};
use axess_core::session::cookies::extract_named_cookie;
use axum::http::{HeaderMap, HeaderValue, header};
use libfuzzer_sys::fuzz_target;

const NAME: &str = "s";
const MAX_VALUE_BYTES: usize = 128;

fn request(fields: &[&[u8]]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for field in fields {
        if let Ok(value) = HeaderValue::from_bytes(field) {
            headers.append(header::COOKIE, value);
        }
    }
    headers
}

/// The one value `NAME` has in `headers`: every value it is given, sorted
/// and made unique, is one.
fn only_value(headers: &HeaderMap) -> Option<String> {
    let mut values: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|field| field.to_str().ok())
        .flat_map(|field| field.split(';'))
        .filter_map(|pair| pair.split_once('='))
        .filter(|(name, _)| name.trim() == NAME)
        .map(|(_, value)| value.trim().to_owned())
        .filter(|value| value.len() <= MAX_VALUE_BYTES)
        .collect();
    values.sort_unstable();
    values.dedup();
    match values.as_slice() {
        [value] => Some(value.clone()),
        _ => None,
    }
}

fn devices(value: &str) {
    let read = PresentedDevice::parse_all(value);
    let mut expected: Vec<PresentedDevice> = Vec::new();
    for entry in value.split('~').take(MAX_DEVICE_COOKIE_ENTRIES) {
        if let Some(entry) = PresentedDevice::parse(entry)
            && expected.iter().all(|kept| kept.id != entry.id)
        {
            expected.push(entry);
        }
    }
    assert_eq!(read, expected, "{value:?}");
    let written: Vec<String> = read
        .iter()
        .map(|entry| cookie_value(&entry.id, &entry.token))
        .collect();
    assert_eq!(PresentedDevice::parse_all(&written.join("~")), read);
}

fuzz_target!(|data: &[u8]| {
    let fields: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    let headers = request(&fields);
    let read = extract_named_cookie(&headers, NAME, MAX_VALUE_BYTES);
    assert_eq!(read, only_value(&headers), "{headers:?}");

    // The order of the fields decides nothing.
    let reversed: Vec<&[u8]> = fields.iter().rev().copied().collect();
    let reversed = request(&reversed);
    assert_eq!(
        extract_named_cookie(&reversed, NAME, MAX_VALUE_BYTES),
        read,
        "{headers:?} in reverse"
    );

    // Nor does what is no value of this name.
    let over = format!("{NAME}={}", "x".repeat(MAX_VALUE_BYTES + 1));
    let mut around: Vec<&[u8]> = vec![b"garbage; S=1; ss=2; =3", over.as_bytes()];
    around.extend(&fields);
    around.push(b"; ;; other=1");
    assert_eq!(
        extract_named_cookie(&request(&around), NAME, MAX_VALUE_BYTES),
        read,
        "{headers:?} among others"
    );

    if let Some(value) = read {
        // A second value takes the first one's answer away.
        let planted = format!("{NAME}={value}x");
        if value.len() < MAX_VALUE_BYTES {
            let mut two = fields.clone();
            two.push(planted.as_bytes());
            assert_eq!(
                extract_named_cookie(&request(&two), NAME, MAX_VALUE_BYTES),
                None,
                "{headers:?} and {planted:?}"
            );
        }
        devices(&value);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        devices(text);
    }
});
