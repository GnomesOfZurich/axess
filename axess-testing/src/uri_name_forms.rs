//! The forms a URI name can be written in inside a certificate, as one table
//! for every test of a reader of such names.
//!
//! A certificate is DER, which writes a name in one form only. BER has others
//! for the same text, and a lenient parser reads them all. The table lives
//! here once, so every reader of a certificate's URI name is tested against
//! the same forms.

/// The tag of `uniformResourceIdentifier` in `GeneralName` (RFC 5280, section
/// 4.2.1.6), a primitive string.
const TAG: u8 = 0x86;

/// One written form of a URI name that is not DER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriNameForm {
    /// The form, for an assertion message.
    pub name: &'static str,
    /// The whole name: tag, length and text.
    pub bytes: Vec<u8>,
}

/// The URI name `uri` as DER writes it.
///
/// # Panics
///
/// When `uri` is longer than 127 bytes, whose length DER writes in more than
/// one byte.
#[must_use]
pub fn in_der(uri: &str) -> Vec<u8> {
    [&[TAG, short_length(uri)], uri.as_bytes()].concat()
}

/// The URI name `uri` in every form that is not DER and reads as the same
/// text: as a constructed string, with its length in one and in two bytes
/// more than it needs, and with its tag in the long form.
///
/// # Panics
///
/// When `uri` is longer than 127 bytes, as for [`in_der`].
#[must_use]
pub fn not_in_der(uri: &str) -> Vec<UriNameForm> {
    let length = short_length(uri);
    let form = |name, header: &[u8]| UriNameForm {
        name,
        bytes: [header, uri.as_bytes()].concat(),
    };
    vec![
        form("a constructed string", &[0xA6, length]),
        form("a length in a byte more", &[TAG, 0x81, length]),
        form("a length in two bytes more", &[TAG, 0x82, 0x00, length]),
        form("a tag in the long form", &[0x9F, 0x06, length]),
    ]
}

/// The length of `uri` in the one byte DER gives a length up to 127.
fn short_length(uri: &str) -> u8 {
    u8::try_from(uri.len())
        .ok()
        .filter(|length| *length < 0x80)
        .expect("a URI of at most 127 bytes")
}
