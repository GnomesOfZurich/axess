// Fuzz the readers of the XML AWS STS answers with: `parse_success`, which
// takes the temporary credentials out of an answer, and
// `StsErrorFields::read`, which takes the fault's code out of a refusal, a
// whole one or one cut at the read bound.
//
// Invariant: an answer that reads holds three credentials that are not
// empty, and the same values written into a document of this target's own,
// in references or as character data, are read again as they were, when XML
// can spell them. A refusal's code decides whether a caller tries again, so
// what is read from a document cut anywhere is what is read from the whole
// one, or nothing; only the message may be the beginning of the whole
// message. The fields of a refusal built from the input are the input, up
// to the bound the reader keeps.
#![no_main]

use axess_core::testing::sts_parsers::{StsRefusalFields, read_sts_answer, read_sts_refusal};
use axess_core::workload::outbound::cloud_sts::aws::AssumeRoleWithWebIdentityResponse;
use libfuzzer_sys::fuzz_target;

/// The most bytes of a field a refusal keeps, past which it is cut at the
/// next character: the bound the reader's documentation states.
const KEPT_BYTES: usize = 512;

/// Whether XML 1.0 can carry `c`, and carry it unchanged: a carriage return
/// is read as a line feed unless a reference spells it.
fn is_xml(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

/// `text` with every character that means something to XML, and every
/// space, as a reference.
fn references(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_string(),
            c => format!("&#x{:x};", u32::from(c)),
        })
        .collect()
}

/// `text` as character data, its own end markers split.
fn character_data(text: &str) -> String {
    format!("<![CDATA[{}]]>", text.replace("]]>", "]]]]><![CDATA[>"))
}

fn cuts(body: &str) {
    let whole = read_sts_refusal(body);
    let step = body.len() / 5 + 1;
    for at in (0..body.len()).step_by(step) {
        let cut = read_sts_refusal(&body[..body.floor_char_boundary(at)]);
        let same_or_none =
            |cut: &Option<String>, whole: &Option<String>| cut.is_none() || cut == whole;
        assert!(
            same_or_none(&cut.fault_type, &whole.fault_type)
                && same_or_none(&cut.code, &whole.code)
                && same_or_none(&cut.request_id, &whole.request_id),
            "{cut:?} of {whole:?} at {at} in {body:?}"
        );
        if let Some(message) = &cut.message {
            let whole = whole.message.as_deref().unwrap_or_default();
            assert!(
                whole.starts_with(message.as_str()),
                "{message:?} of {whole:?}"
            );
        }
    }
}

fn answers(body: &str) {
    let Some(read) = read_sts_answer(body) else {
        return;
    };
    let credentials = &read.credentials;
    assert!(!credentials.access_key_id.is_empty());
    assert!(!credentials.secret_access_key.is_empty());
    assert!(!credentials.session_token.is_empty());
    // The reader takes a control character as it stands, which no document can
    // spell: such an answer cannot be written again.
    let values = [
        &*credentials.access_key_id,
        &*credentials.secret_access_key,
        &*credentials.session_token,
        &read.assumed_role_arn,
        &read.assumed_role_id,
        &read.subject_from_web_identity_token,
        read.provider.as_deref().unwrap_or_default(),
        read.audience.as_deref().unwrap_or_default(),
    ];
    if !values.iter().all(|value| value.chars().all(is_xml)) {
        return;
    }
    let optional = |name: &str, value: &Option<String>| match value {
        Some(value) => format!("<{name}>{}</{name}>", references(value)),
        None => String::new(),
    };
    let written = format!(
        "<R><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>{}</AccessKeyId>\
         <SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken>\
         <Expiration>{}</Expiration></Credentials><AssumedRoleUser><Arn>{}</Arn>\
         <AssumedRoleId>{}</AssumedRoleId></AssumedRoleUser>\
         <SubjectFromWebIdentityToken>{}</SubjectFromWebIdentityToken>{}{}\
         </AssumeRoleWithWebIdentityResult></R>",
        references(&credentials.access_key_id),
        references(&credentials.secret_access_key),
        references(&credentials.session_token),
        credentials.expiration,
        references(&read.assumed_role_arn),
        references(&read.assumed_role_id),
        references(&read.subject_from_web_identity_token),
        optional("Provider", &read.provider),
        optional("Audience", &read.audience),
    );
    let again = read_sts_answer(&written).unwrap_or_else(|| panic!("{written:?} is not read"));
    let secrets = |read: &AssumeRoleWithWebIdentityResponse| {
        let credentials = &read.credentials;
        [
            credentials.access_key_id.to_string(),
            credentials.secret_access_key.to_string(),
            credentials.session_token.to_string(),
        ]
    };
    assert_eq!(secrets(&again), secrets(&read));
    assert_eq!(again.credentials.expiration, credentials.expiration);
    assert_eq!(again.assumed_role_arn, read.assumed_role_arn);
    assert_eq!(again.assumed_role_id, read.assumed_role_id);
    assert_eq!(
        again.subject_from_web_identity_token,
        read.subject_from_web_identity_token
    );
    assert_eq!(again.provider, read.provider);
    assert_eq!(again.audience, read.audience);
}

/// A field as the reader keeps it: whole, or up to the first character past
/// the bound.
fn kept(text: &str) -> Option<String> {
    let mut kept = String::new();
    for c in text.chars() {
        if kept.len() > KEPT_BYTES {
            break;
        }
        kept.push(c);
    }
    Some(kept)
}

fn built(text: &str) {
    let text: String = text.chars().filter(|&c| is_xml(c)).collect();
    let fields: Vec<&str> = text.splitn(4, '\n').collect();
    let field = |at: usize| fields.get(at).copied().unwrap_or_default();
    let expected = StsRefusalFields {
        fault_type: kept(field(0)),
        code: kept(field(1)),
        message: kept(field(3)),
        request_id: kept(field(2)),
    };
    let spellings: [fn(&str) -> String; 2] = [references, character_data];
    for (at, spell) in spellings.into_iter().enumerate() {
        // Character data cannot spell a carriage return.
        if at == 1 && text.contains('\r') {
            continue;
        }
        let body = format!(
            "<?xml version=\"1.0\"?><E xmlns=\"urn:a\"><Error><Type>{}</Type><Code>{}</Code>\
             <Message>{}</Message><Code>Second</Code></Error><RequestId>{}</RequestId></E>",
            spell(field(0)),
            spell(field(1)),
            spell(field(3)),
            spell(field(2)),
        );
        assert_eq!(read_sts_refusal(&body), expected, "{body:?}");
        cuts(&body);
    }
}

fuzz_target!(|body: &str| {
    answers(body);
    cuts(body);
    built(body);
});
