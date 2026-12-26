// Fuzz `axess_factors::mtls::peek_spiffe`, which reads a workload's identity
// out of the certificate its connection presented.
//
// Invariant: the identity it answers is the whole of one URI name in the
// certificate, written there as DER writes one, and reads as itself; and the
// parts it answers put together are that identity. Whatever stands after the
// identity in the name stays with it, so a certificate for a longer or a
// shorter name is never read as this one. A genuine certificate whose
// identity is replaced by text of the input, of the same length, names that
// text or nobody.
//
// The input is the certificate, and its first bytes the text.
#![no_main]

use axess_core::principal::WorkloadId;
use axess_factors::mtls::peek_spiffe;
use libfuzzer_sys::fuzz_target;

/// The certificate of `spiffe://example.org/billing/acme`.
const GENUINE: &[u8] = include_bytes!("../seeds/peer_certificate/workload.der");
const IDENTITY: &[u8] = b"spiffe://example.org/billing/acme";

const SCHEME: &[u8] = b"spiffe://";

/// The tag and the length DER writes before a URI name of `length` bytes.
fn name_header(length: usize) -> Vec<u8> {
    let bytes = length.to_be_bytes();
    let significant = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let bytes = &bytes[significant..];
    let mut header = vec![0x86];
    if length > 0x7F {
        header.push(0x80 | bytes.len() as u8);
    }
    header.extend_from_slice(bytes);
    header
}

fn position(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|part| part == needle)
}

/// The identity of `certificate`, held to its bytes.
fn read(certificate: &[u8]) -> Option<String> {
    let parts = peek_spiffe(&certificate.into()).ok()?;
    let id = parts.workload_id.as_str().to_owned();
    let header = name_header(id.len());
    let written = certificate
        .windows(header.len() + id.len())
        .filter_map(|name| name.strip_prefix(header.as_slice()))
        // The scheme may be written in capitals; the rest is as it stands.
        .any(|name| {
            let (scheme, rest) = name.split_at(SCHEME.len());
            scheme.eq_ignore_ascii_case(SCHEME) && rest == &id.as_bytes()[SCHEME.len()..]
        });
    assert!(written, "{id:?} is no whole name of the certificate");
    let built = WorkloadId::build(&parts.trust_domain, &parts.service_name, &parts.tenant_slug);
    assert_eq!(built.ok().as_ref(), Some(&parts.workload_id));
    Some(id)
}

fuzz_target!(|data: &[u8]| {
    read(data);

    let mut forged = GENUINE.to_vec();
    let at = position(GENUINE, IDENTITY).expect("the certificate names its workload");
    for (place, byte) in forged[at..at + IDENTITY.len()].iter_mut().zip(data) {
        *place = *byte;
    }
    let name = String::from_utf8_lossy(&forged[at..at + IDENTITY.len()]).into_owned();
    if let Some(id) = read(&forged) {
        assert!(id.eq_ignore_ascii_case(&name), "{id:?} for {name:?}");
    }
});
