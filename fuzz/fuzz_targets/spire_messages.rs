// Fuzz the decoders of the SPIFFE Workload API, which read what the SPIRE
// agent answers: the gRPC frames and the five protobuf messages in them, a
// workload's private key among them.
//
// Invariant: the frames of a stream are the same however the transport cut
// it into chunks, and are the frames an independent reading of the prefixes
// finds. A message that is read stays the same message with a field no
// version of the API defines before it or after it, and one that is refused
// stays refused behind such a field; none holds more entries than the decoders' stated
// limits. An answer built from the input is read as the values it was built
// from, in their order.
//
// The input's first byte is the size of the chunks; the rest is a stream of
// frames, one message, and the values of a built answer.
#![no_main]

use axess_core::testing::spire_parsers::{
    FramesEnd, JwtSvidFields, X509SvidAnswer, X509SvidFields, read_frames, read_jwt_bundles,
    read_jwt_svids, read_validated_jwt_svid, read_x509_bundles, read_x509_svids,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

/// The bound the frames are read under: small, so an input reaches it.
const MAX_MESSAGE_BYTES: usize = 200;

fn varint(out: &mut Vec<u8>, mut value: usize) {
    while value > 0x7F {
        out.push(0x80 | (value & 0x7F) as u8);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Field `number` holding `value`, as protobuf writes a string, a byte
/// string or a message.
fn field(number: usize, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(&mut out, number << 3 | 2);
    varint(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// The frames of `stream` by their prefixes alone.
fn frames(mut stream: &[u8]) -> (Vec<Vec<u8>>, FramesEnd) {
    let mut messages = Vec::new();
    loop {
        let Some((prefix, rest)) = stream.split_first_chunk::<5>() else {
            let end = if stream.is_empty() {
                FramesEnd::Whole
            } else {
                FramesEnd::Partial
            };
            return (messages, end);
        };
        let [flag, length @ ..] = *prefix;
        let length = u32::from_be_bytes(length) as usize;
        if flag != 0 || length > MAX_MESSAGE_BYTES {
            return (messages, FramesEnd::Refused);
        }
        if rest.len() < length {
            return (messages, FramesEnd::Partial);
        }
        messages.push(rest[..length].to_vec());
        stream = &rest[length..];
    }
}

/// `read` answers `message` as it answers it among unknown fields.
fn ignores_unknown_fields<T: PartialEq + std::fmt::Debug>(
    message: &[u8],
    read: impl Fn(&[u8]) -> Option<T>,
) -> Option<T> {
    let answer = read(message);
    let unknown = field(1000, b"from a newer agent");
    let number = [0xF8, 0x3E, 0x07]; // field 1007, a varint
    let before = [&unknown[..], &number, message].concat();
    assert_eq!(read(&before), answer, "{message:02x?}");
    // After it as well, unless it was refused: a message that ends inside a
    // field is completed by the bytes after it.
    if answer.is_some() {
        assert_eq!(read(&[message, &unknown].concat()), answer);
    }
    answer
}

fn arbitrary_message(message: &[u8]) {
    if let Some(answer) = ignores_unknown_fields(message, read_x509_svids) {
        assert!(answer.svids.len() <= 64 && answer.crls.len() <= 256);
        assert!(answer.federated_bundles.len() <= 256);
        assert_eq!(read_x509_svids(&encode_x509(&answer)), Some(answer));
    }
    if let Some(answer) = ignores_unknown_fields(message, read_x509_bundles) {
        assert!(answer.bundles.len() <= 256 && answer.crls.len() <= 256);
    }
    if let Some(bundles) = ignores_unknown_fields(message, read_jwt_bundles) {
        assert!(bundles.len() <= 256);
    }
    if let Some(svids) = ignores_unknown_fields(message, read_jwt_svids) {
        assert!(svids.len() <= 64);
        assert_eq!(read_jwt_svids(&encode_jwt(&svids)), Some(svids));
    }
    if let Some((_, claims)) = ignores_unknown_fields(message, read_validated_jwt_svid) {
        // Every claim is JSON, so a claim reader reads what was decoded.
        let text = serde_json::to_string(&claims).expect("claims are JSON");
        let again = serde_json::from_str(&text).expect("claims read back");
        let claims = Value::Object(claims);
        assert!(same(&again, &claims), "{claims} is read back as {again}");
    }
}

/// Whether two values are equal, but for the last digits of a number with a
/// fraction, which `serde_json` reads fast rather than to the last bit.
fn same(one: &Value, other: &Value) -> bool {
    match (one, other) {
        (Value::Number(one), Value::Number(other)) if one.is_f64() && other.is_f64() => {
            let (one, other) = (one.as_f64(), other.as_f64());
            one.zip(other).is_some_and(|(one, other)| {
                (one - other).abs() <= other.abs() * 1e-15 + f64::MIN_POSITIVE
            })
        }
        (Value::Array(one), Value::Array(other)) => {
            one.len() == other.len() && one.iter().zip(other).all(|(one, other)| same(one, other))
        }
        (Value::Object(one), Value::Object(other)) => {
            one.len() == other.len()
                && one
                    .iter()
                    .all(|(name, value)| other.get(name).is_some_and(|other| same(value, other)))
        }
        _ => one == other,
    }
}

fn encode_x509(answer: &X509SvidAnswer) -> Vec<u8> {
    let mut out = Vec::new();
    for svid in &answer.svids {
        let fields = [
            svid.spiffe_id.as_bytes(),
            &svid.cert_chain,
            &svid.private_key,
            &svid.bundle,
            svid.hint.as_bytes(),
        ];
        let message: Vec<u8> = (1..)
            .zip(fields)
            .flat_map(|(number, value)| field(number, value))
            .collect();
        out.extend(field(1, &message));
    }
    for crl in &answer.crls {
        out.extend(field(2, crl));
    }
    for (domain, bundle) in &answer.federated_bundles {
        let entry = [field(1, domain.as_bytes()), field(2, bundle)].concat();
        out.extend(field(3, &entry));
    }
    out
}

fn encode_jwt(svids: &[JwtSvidFields]) -> Vec<u8> {
    svids
        .iter()
        .flat_map(|svid| {
            let message = [
                field(1, svid.spiffe_id.as_bytes()),
                field(2, svid.token.as_bytes()),
                field(3, svid.hint.as_bytes()),
            ];
            field(1, &message.concat())
        })
        .collect()
}

/// Answers whose values are pieces of the input.
fn built(data: &[u8]) {
    let pieces: Vec<&[u8]> = data.chunks(7).take(40).collect();
    let text = |at: usize| -> String {
        pieces
            .get(at)
            .map(|piece| String::from_utf8_lossy(piece).into_owned())
            .unwrap_or_default()
    };
    let bytes = |at: usize| pieces.get(at).copied().unwrap_or_default().to_vec();
    let x509 = X509SvidAnswer {
        svids: (0..pieces.len() / 5)
            .map(|at| X509SvidFields {
                spiffe_id: text(at * 5),
                cert_chain: bytes(at * 5 + 1),
                private_key: bytes(at * 5 + 2),
                bundle: bytes(at * 5 + 3),
                hint: text(at * 5 + 4),
            })
            .collect(),
        crls: (0..pieces.len() / 9).map(bytes).collect(),
        federated_bundles: (0..pieces.len() / 8)
            .map(|at| (text(at), bytes(at + 1)))
            .collect(),
    };
    assert_eq!(read_x509_svids(&encode_x509(&x509)), Some(x509));
    let jwt: Vec<JwtSvidFields> = (0..pieces.len() / 3)
        .map(|at| JwtSvidFields {
            spiffe_id: text(at * 3),
            token: text(at * 3 + 1),
            hint: text(at * 3 + 2),
        })
        .collect();
    assert_eq!(read_jwt_svids(&encode_jwt(&jwt)), Some(jwt));
}

fuzz_target!(|data: &[u8]| {
    let Some((&size, data)) = data.split_first() else {
        return;
    };
    let whole = read_frames([data], MAX_MESSAGE_BYTES);
    assert_eq!(whole, frames(data), "{data:02x?}");
    let chunks = data.chunks(usize::from(size % 9) + 1);
    assert_eq!(read_frames(chunks, MAX_MESSAGE_BYTES), whole, "{data:02x?}");

    for message in whole.0.iter().map(Vec::as_slice).chain([data]) {
        arbitrary_message(message);
    }
    built(data);
});
