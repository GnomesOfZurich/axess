//! The forms in which a certificate can say that it may sign others, or that
//! it may not, as one table for every test of a reader that refuses a leaf
//! which may.
//!
//! Two extensions decide it: basic constraints (RFC 5280, section 4.2.1.9)
//! and key usage (section 4.2.1.3). DER writes each in one form; a parser
//! that takes others for the same, or for nothing at all, lets a certificate
//! authority through as a leaf.

/// The identifier of the basic constraints extension.
pub const BASIC_CONSTRAINTS: [u64; 4] = [2, 5, 29, 19];

/// The identifier of the key usage extension.
pub const KEY_USAGE: [u64; 4] = [2, 5, 29, 15];

/// One written form of an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionForm {
    /// The form, for an assertion message.
    pub name: &'static str,
    /// The identifier of the extension.
    pub oid: [u64; 4],
    /// The value of the extension, as it stands in its octet string.
    pub value: &'static [u8],
}

const fn basic(name: &'static str, value: &'static [u8]) -> ExtensionForm {
    ExtensionForm {
        name,
        oid: BASIC_CONSTRAINTS,
        value,
    }
}

const fn usage(name: &'static str, value: &'static [u8]) -> ExtensionForm {
    ExtensionForm {
        name,
        oid: KEY_USAGE,
        value,
    }
}

/// The forms of a certificate that may not sign.
pub const MAY_NOT_SIGN: [ExtensionForm; 4] = [
    basic("no cA", &[0x30, 0x00]),
    basic("cA written out as false", &[0x30, 0x03, 0x01, 0x01, 0x00]),
    usage("digitalSignature", &[0x03, 0x02, 0x07, 0x80]),
    usage("decipherOnly", &[0x03, 0x03, 0x07, 0x08, 0x80]),
];

/// The forms of a certificate that may sign, in DER.
pub const MAY_SIGN: [ExtensionForm; 5] = [
    basic("cA", &[0x30, 0x03, 0x01, 0x01, 0xFF]),
    basic(
        "cA and a path length",
        &[0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00],
    ),
    usage("keyCertSign", &[0x03, 0x02, 0x02, 0x04]),
    usage("cRLSign", &[0x03, 0x02, 0x01, 0x02]),
    usage(
        "keyCertSign and decipherOnly",
        &[0x03, 0x03, 0x07, 0x04, 0x80],
    ),
];

/// Forms no DER has, each of which a lenient reader can take for a
/// certificate that may sign.
pub const MAY_SIGN_NOT_IN_DER: [ExtensionForm; 17] = [
    basic("cA as 01", &[0x30, 0x03, 0x01, 0x01, 0x01]),
    basic("cA in two bytes", &[0x30, 0x04, 0x01, 0x02, 0xFF, 0xFF]),
    basic(
        "cA with a length in a byte more",
        &[0x30, 0x04, 0x01, 0x81, 0x01, 0xFF],
    ),
    basic(
        "cA with a tag in the long form",
        &[0x30, 0x04, 0x1F, 0x01, 0x01, 0xFF],
    ),
    basic("cA as a constructed value", &[0x30, 0x03, 0x21, 0x01, 0xFF]),
    basic(
        "a sequence with a length in a byte more",
        &[0x30, 0x81, 0x03, 0x01, 0x01, 0xFF],
    ),
    basic(
        "a sequence of indefinite length",
        &[0x30, 0x80, 0x01, 0x01, 0xFF, 0x00, 0x00],
    ),
    basic(
        "cA and a negative path length",
        &[0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0xFF],
    ),
    basic(
        "cA and a path length past 32 bits",
        &[
            0x30, 0x0A, 0x01, 0x01, 0xFF, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
        ],
    ),
    basic(
        "a path length before cA",
        &[0x30, 0x06, 0x02, 0x01, 0x00, 0x01, 0x01, 0xFF],
    ),
    basic(
        "cA and a third element",
        &[0x30, 0x08, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00, 0x05, 0x00],
    ),
    basic(
        "cA behind an empty sequence",
        &[0x30, 0x00, 0x30, 0x03, 0x01, 0x01, 0xFF],
    ),
    basic("cA as a set", &[0x31, 0x03, 0x01, 0x01, 0xFF]),
    usage(
        "keyCertSign with a length in a byte more",
        &[0x03, 0x81, 0x02, 0x02, 0x04],
    ),
    usage(
        "keyCertSign as a constructed string",
        &[0x23, 0x04, 0x03, 0x02, 0x02, 0x04],
    ),
    usage(
        "keyCertSign among the bits not used",
        &[0x03, 0x02, 0x07, 0x84],
    ),
    usage(
        "keyCertSign behind another usage",
        &[0x03, 0x02, 0x07, 0x80, 0x03, 0x02, 0x02, 0x04],
    ),
];

/// The forms of the frame around `value`, the value of the extension
/// `oid` (its bytes, tag and length left out): the bytes of the extension, or
/// of the two where it stands twice. The first is the form of DER, and no
/// other is.
///
/// `harmless` is a value of the same extension that gives no right to sign.
/// Where the extension stands twice, it is in the first.
pub fn frames(oid: &[u8], value: &[u8], harmless: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let oid = tlv(0x06, oid);
    let octets = tlv(0x04, value);
    let extension = |parts: &[&[u8]]| tlv(0x30, &parts.concat());
    let critical = [0x01, 0x01, 0xFF];
    let mut padded = vec![0x04, 0x81];
    padded.extend_from_slice(&octets[1..]);
    let mut long = vec![0x30, 0x81];
    long.extend_from_slice(&extension(&[&oid, &octets])[1..]);
    let twice = [
        extension(&[&oid, &tlv(0x04, harmless)]),
        extension(&[&oid, &octets]),
    ];
    vec![
        ("DER", extension(&[&oid, &critical, &octets])),
        (
            "critical as 01",
            extension(&[&oid, &[0x01, 0x01, 0x01], &octets]),
        ),
        (
            "critical written out as false",
            extension(&[&oid, &[0x01, 0x01, 0x00], &octets]),
        ),
        (
            "critical in two bytes",
            extension(&[&oid, &[0x01, 0x02, 0xFF, 0xFF], &octets]),
        ),
        (
            "critical twice",
            extension(&[&oid, &critical, &critical, &octets]),
        ),
        (
            "an octet string with a length in a byte more",
            extension(&[&oid, &padded]),
        ),
        (
            "a constructed octet string",
            extension(&[&oid, &tlv(0x24, &octets)]),
        ),
        (
            "a value under another tag",
            extension(&[&oid, &tlv(0x0C, value)]),
        ),
        (
            "a third element",
            extension(&[&oid, &octets, &[0x05, 0x00]]),
        ),
        (
            "a second octet string",
            extension(&[&oid, &tlv(0x04, harmless), &octets]),
        ),
        ("an extension with a length in a byte more", long),
        ("an extension that stands twice", twice.concat()),
        (
            "an extension as a set",
            tlv(0x31, &[oid.as_slice(), &octets].concat()),
        ),
    ]
}

/// `certificate`, DER, with `extension` as it is behind its last extension.
/// Its signature no longer fits.
///
/// # Panics
///
/// Panics if `certificate` is not a certificate with extensions.
pub fn with_extension_behind(certificate: &[u8], extension: &[u8]) -> Vec<u8> {
    let mut parts = split(content(certificate));
    let mut signed = split(content(parts[0]));
    let last = signed.pop().expect("a certificate has fields");
    assert_eq!(last[0], 0xA3, "the extensions are the last field");
    let extensions = [content(content(last)), extension].concat();
    let extensions = tlv(0xA3, &tlv(0x30, &extensions));
    signed.push(&extensions);
    let signed = tlv(0x30, &signed.concat());
    parts[0] = &signed;
    tlv(0x30, &parts.concat())
}

/// `content` under `tag`, with its length as DER writes it.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = u16::try_from(content.len())
        .expect("a short value")
        .to_be_bytes();
    let mut written = vec![tag];
    match length {
        [0, low] if low < 0x80 => written.push(low),
        [0, low] => written.extend([0x81, low]),
        [high, low] => written.extend([0x82, high, low]),
    }
    written.extend_from_slice(content);
    written
}

/// Where the content of the value at the start of `der` begins and ends.
fn bounds(der: &[u8]) -> (usize, usize) {
    match der[1] {
        0x81 => (3, 3 + usize::from(der[2])),
        0x82 => (4, 4 + usize::from(u16::from_be_bytes([der[2], der[3]]))),
        low => (2, 2 + usize::from(low)),
    }
}

/// The content of the value at the start of `der`.
fn content(der: &[u8]) -> &[u8] {
    let (from, to) = bounds(der);
    &der[from..to]
}

/// The values that stand one after another in `der`.
fn split(mut der: &[u8]) -> Vec<&[u8]> {
    let mut values = Vec::new();
    while !der.is_empty() {
        let (value, rest) = der.split_at(bounds(der).1);
        values.push(value);
        der = rest;
    }
    values
}
