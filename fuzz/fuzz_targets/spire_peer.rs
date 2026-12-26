// Fuzz the verifiers of a SPIRE peer, which read the certificate the other
// end of a connection presents and decide which workload it is.
//
// Invariant: a peer is admitted only when its certificate is signed by the
// authority of the trust domain, names the one workload that is waited for
// in the encoding of DER, and says in no spelling that it may sign others. As
// a server and as a client it is answered alike.
//
// The certificate is made and signed on the spot, so that the input reaches
// what stands behind the signature: its first byte chooses the extension the
// rest is the value of (the subject alternative name, basic constraints, or
// the key usage), or has the rest presented as a whole certificate.
#![no_main]

use std::sync::LazyLock;

use axess_clock::Timestamp;
use axess_core::principal::WorkloadId;
use axess_core::testing::spire_parsers::peer_admitted;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey};
use libfuzzer_sys::fuzz_target;

const IDENTITY: &str = "spiffe://example.org/billing/acme";
const NOW: i64 = 1_767_323_045;

/// PKCS#8 around the P-256 private key 1, whose public key is the base point
/// of the curve: a key everyone knows, which signs for the one authority of
/// this target.
const PRIVATE_KEY_PREFIX: [u8; 35] = [
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01,
    0x01, 0x04, 0x20,
];
const X: &str = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY";
const Y: &str = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const UTC_TIME: u8 = 0x17;

/// ecPublicKey and prime256v1 (RFC 5480), and ecdsa-with-SHA256 (RFC 5758).
const EC_KEY_ON_P256: [u8; 21] = [
    0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
    0xce, 0x3d, 0x03, 0x01, 0x07,
];
const ECDSA_WITH_SHA256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

/// The last number of an extension's identifier under 2.5.29.
const KEY_USAGE: u8 = 15;
const ALTERNATIVE_NAME: u8 = 17;
const BASIC_CONSTRAINTS: u8 = 19;

static KEY: LazyLock<EncodingKey> = LazyLock::new(|| {
    let mut der = PRIVATE_KEY_PREFIX.to_vec();
    der.extend([0; 31]);
    der.push(1);
    EncodingKey::from_ec_der(&der)
});

static PEER: LazyLock<WorkloadId> =
    LazyLock::new(|| WorkloadId::parse(IDENTITY).expect("a SPIFFE ID"));

/// The authority. The forms every issuer writes are admitted under it, or the
/// target would hold whatever the verifiers did.
static AUTHORITY: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let authority = certificate(&[(BASIC_CONSTRAINTS, &[0x30, 0x03, 0x01, 0x01, 0xff])]);
    for (which, value) in [
        (ALTERNATIVE_NAME, der(SEQUENCE, &name())),
        (BASIC_CONSTRAINTS, vec![0x30, 0x00]),
        (KEY_USAGE, vec![0x03, 0x02, 0x07, 0x80]),
    ] {
        let leaf = leaf_with(which, &value);
        assert!(admitted(&authority, &leaf), "extension {which} is genuine");
    }
    authority
});

/// `tag`, the length of `content` as DER writes it, and `content`.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len().to_be_bytes();
    let significant = length.iter().position(|&b| b != 0).unwrap_or(length.len());
    let mut out = vec![tag];
    match content.len() {
        short @ 0..=0x7f => out.push(short as u8),
        _ => {
            out.push(0x80 | (length.len() - significant) as u8);
            out.extend_from_slice(&length[significant..]);
        }
    }
    out.extend_from_slice(content);
    out
}

/// The name of the workload as DER writes it.
fn name() -> Vec<u8> {
    der(0x86, IDENTITY.as_bytes())
}

/// A number of the 32 bytes of `half`, as DER writes it.
fn number(half: &[u8]) -> Vec<u8> {
    let significant = half.iter().position(|&b| b != 0).unwrap_or(31);
    let mut content = half[significant..].to_vec();
    if content[0] > 0x7f {
        content.insert(0, 0);
    }
    der(INTEGER, &content)
}

/// A certificate with `extensions`, signed with the one key.
fn certificate(extensions: &[(u8, &[u8])]) -> Vec<u8> {
    let extensions: Vec<u8> = extensions
        .iter()
        .flat_map(|(which, value)| {
            let id = [0x06, 0x03, 0x55, 0x1d, *which];
            der(SEQUENCE, &[&id[..], &der(OCTET_STRING, value)].concat())
        })
        .collect();
    // The common name "a", for the issuer and the subject.
    let who = [
        0x30, 0x0c, 0x31, 0x0a, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'a',
    ];
    let times = [
        der(UTC_TIME, b"250101000000Z"),
        der(UTC_TIME, b"490101000000Z"),
    ];
    let half = |half| URL_SAFE_NO_PAD.decode(half).expect("a coordinate");
    let point = [&[0x00, 0x04][..], &half(X), &half(Y)].concat();
    let content = [
        &[0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01][..],
        &ECDSA_WITH_SHA256,
        &who,
        &der(SEQUENCE, &times.concat()),
        &who,
        &der(
            SEQUENCE,
            &[&EC_KEY_ON_P256[..], &der(BIT_STRING, &point)].concat(),
        ),
        &der(0xa3, &der(SEQUENCE, &extensions)),
    ]
    .concat();
    let signed = der(SEQUENCE, &content);
    let signature =
        axess_factors::jwt::sign(&signed, &KEY, Algorithm::ES256).expect("the key signs");
    let signature = URL_SAFE_NO_PAD.decode(signature).expect("a signature");
    let (r, s) = signature.split_at(32);
    let signature = der(SEQUENCE, &[number(r), number(s)].concat());
    let signature = der(BIT_STRING, &[&[0x00][..], &signature].concat());
    der(
        SEQUENCE,
        &[&signed[..], &ECDSA_WITH_SHA256, &signature].concat(),
    )
}

/// The certificate of the workload, whose extension `which` has the value
/// `value`.
fn leaf_with(which: u8, value: &[u8]) -> Vec<u8> {
    if which == ALTERNATIVE_NAME {
        return certificate(&[(which, value)]);
    }
    let names = der(SEQUENCE, &name());
    certificate(&[(ALTERNATIVE_NAME, &names), (which, value)])
}

fn admitted(authority: &[u8], leaf: &[u8]) -> bool {
    let now = Timestamp::from_unix_seconds(NOW).expect("a time inside the range");
    let (server, client) = peer_admitted(authority, &PEER, leaf, now);
    assert_eq!(server, client, "one certificate, two answers");
    server
}

/// The content of `value`, when that is `tag` with a length of one byte and
/// nothing after it.
fn content(value: &[u8], tag: u8) -> Option<&[u8]> {
    let (&[first, length], content) = value.split_first_chunk()?;
    (first == tag && length < 0x80 && content.len() == usize::from(length)).then_some(content)
}

/// Whether `value`, that of the extension `which`, is one an admitted leaf may
/// have.
fn harmless(which: u8, value: &[u8]) -> bool {
    match which {
        // The name stands there whole, in capitals or not as far as its
        // scheme goes.
        ALTERNATIVE_NAME => value.windows(name().len()).any(|part| {
            part[..2] == name()[..2]
                && part[2..11].eq_ignore_ascii_case(b"spiffe://")
                && part[11..] == name()[11..]
        }),
        // No boolean, or the one that is false, and then at most a number.
        BASIC_CONSTRAINTS => content(value, SEQUENCE).is_some_and(|fields| {
            let rest = fields.strip_prefix(&[0x01, 0x01, 0x00]).unwrap_or(fields);
            rest.is_empty() || content(rest, INTEGER).is_some()
        }),
        // Neither the sixth nor the seventh bit.
        _ => matches!(content(value, BIT_STRING), Some([_, rest @ ..])
            if rest.first().is_none_or(|first| first & 0x06 == 0)),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((choice, rest)) = data.split_first() else {
        return;
    };
    let which = match choice % 4 {
        0 => ALTERNATIVE_NAME,
        1 => BASIC_CONSTRAINTS,
        2 => KEY_USAGE,
        _ => {
            assert!(!admitted(&AUTHORITY, rest), "nobody signed this");
            return;
        }
    };
    if admitted(&AUTHORITY, &leaf_with(which, rest)) {
        assert!(harmless(which, rest), "{which}: {rest:02x?}");
    }
});
