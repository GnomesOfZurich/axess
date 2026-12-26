//! What a signed request's head says: the signature header and the declared
//! length of the body.

use super::SIGNATURE_HEADER;
use axum::http::{HeaderMap, header::CONTENT_LENGTH};

/// A signature a request carries, with the scheme it was made under.
pub(super) enum Scheme {
    V1([u8; 32]),
    V2([u8; 32]),
    V3([u8; 32]),
}

pub(super) fn declared_length(headers: &HeaderMap) -> Option<usize> {
    headers.get(CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

/// `t=<seconds>` and one or more of `v1=<64 hex>`, `v2=<64 hex>`,
/// `v3=<64 hex>`, in any order, other pairs ignored: the stamp, and the
/// signatures with the highest scheme first.
pub(super) fn parse_header(headers: &HeaderMap) -> Option<(i64, [Option<Scheme>; 3])> {
    let value = headers.get(SIGNATURE_HEADER)?.to_str().ok()?;
    let (mut stamp, mut v1, mut v2, mut v3) = (None, None, None, None);
    for pair in value.split(',') {
        match pair.trim().split_once('=')? {
            ("t", digits) => stamp = Some(digits.parse::<i64>().ok()?),
            ("v1", hex) => v1 = Some(Scheme::V1(decode_hex(hex)?)),
            ("v2", hex) => v2 = Some(Scheme::V2(decode_hex(hex)?)),
            ("v3", hex) => v3 = Some(Scheme::V3(decode_hex(hex)?)),
            _ => {}
        }
    }
    Some((stamp?, [v3, v2, v1]))
}

fn decode_hex(hex: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    axess_rng::hex::decode_to_slice(hex, &mut out).ok()?;
    Some(out)
}
