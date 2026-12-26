// Fuzz `axess_factors::bearer::validate_bearer_token`, which reads the
// `Authorization` header of any request to a route for workloads.
//
// Invariant: a token the issuer signed is admitted as the subject it names,
// however the header spells the scheme and the space after it, and no header
// this target makes from the input names anyone else: the input as the whole
// header, as the token, in the place of the token's header, claims or
// signature, and the genuine token with one character changed, taken away or
// added are each refused, or are the genuine token. Nothing but another
// scheme, or no header, is answered as a request without a token.
//
// The input's first three bytes choose the change; the rest is the text.
#![no_main]

use std::sync::{Arc, LazyLock};

use axess_clock::SignedDuration;
use axess_core::local_idp::{LocalIdp, LocalIdpSigningKey, MemoryLocalIdpKeyStore, MintClaims};
use axess_core::testing::{MockClock, MockRng};
use axess_factors::bearer::{BearerConfig, BearerIssuerConfig, validate_bearer_token};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use libfuzzer_sys::fuzz_target;

const ISSUER: &str = "https://issuer.example";
const AUDIENCE: &str = "api";
const SUBJECT: &str = "spiffe://example.org/billing/acme";

struct Fixture {
    config: BearerConfig,
    token: String,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let clock = MockClock::at_reference();
    let key = LocalIdpSigningKey::generate_es256_with_rng(&MockRng::new(7));
    let jwks = serde_json::from_value(serde_json::json!({ "keys": [key.jwk()] }))
        .expect("one key is a key set");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let token = runtime.block_on(async {
        let store = MemoryLocalIdpKeyStore::with_current(key);
        let idp = LocalIdp::from_key_store(ISSUER, store)
            .await
            .expect("the store holds a key")
            .with_clock(Arc::new(clock.clone()));
        let expires_at = MockClock::reference_time()
            .checked_add(SignedDuration::seconds(300))
            .expect("the reference time has a later one");
        let claims = MintClaims::new(SUBJECT, expires_at)
            .with_audience(AUDIENCE)
            .with_issued_at(MockClock::reference_time());
        idp.mint(&claims).await.expect("the token is signed")
    });
    let issuer = BearerIssuerConfig::new(ISSUER, AUDIENCE, Arc::new(jwks));
    let config = BearerConfig::new(vec![issuer]).with_clock(Arc::new(clock));
    Fixture { config, token }
});

/// `header` is refused, asks nothing of the bearer check, or carries the
/// genuine token, by a reading of the header written here.
fn judged(fixture: &Fixture, header: &str) {
    let answer = validate_bearer_token(Some(header), &fixture.config);
    let end = header
        .find(|c: char| c.is_ascii_whitespace())
        .unwrap_or(header.len());
    let (scheme, rest) = header.split_at(end);
    match answer {
        Ok(Some(workload)) => {
            assert_eq!(rest.trim(), fixture.token, "{header:?} is admitted");
            assert_eq!(workload.subject(), SUBJECT);
            assert_eq!(workload.issuer(), ISSUER);
            assert_eq!(workload.audiences(), [AUDIENCE]);
        }
        Ok(None) => assert!(!scheme.eq_ignore_ascii_case("bearer"), "{header:?}"),
        Err(_) => {
            assert!(scheme.eq_ignore_ascii_case("bearer"), "{header:?}");
            assert_ne!(rest.trim(), fixture.token, "{header:?} is refused");
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&[how, at, by], text)) = data.split_first_chunk::<3>() else {
        return;
    };
    let fixture = &*FIXTURE;
    let token = &fixture.token;
    // One spelling an input, so that an input costs few signatures.
    let mut headers = vec![match by % 4 {
        0 => format!("Bearer {token}"),
        1 => format!("bEARER \t {token} "),
        2 => format!("Basic {token}"),
        _ => "Bearer".to_owned(),
    }];

    let at = usize::from(at) * token.len() / 256;
    let c = char::from(b' ' + by % 95);
    let mut changed = token.clone();
    match how % 3 {
        0 => changed.replace_range(at..=at, &c.to_string()),
        1 => changed.insert(at, c),
        _ => {
            changed.remove(at);
        }
    }
    headers.push(format!("Bearer {changed}"));

    if let Ok(text) = std::str::from_utf8(text) {
        headers.push(text.to_owned());
        headers.push(format!("Bearer {text}"));
        let parts: Vec<&str> = token.split('.').collect();
        let (genuine, encoded) = (parts.as_slice(), URL_SAFE_NO_PAD.encode(text));
        let place = usize::from(how / 3) % genuine.len();
        for part in [text, &encoded] {
            let mut parts = genuine.to_vec();
            parts[place] = part;
            headers.push(format!("Bearer {}", parts.join(".")));
        }
        // Claims of the input's under no signature at all.
        headers.push(format!("Bearer eyJhbGciOiJub25lIn0.{encoded}."));
    }
    for header in headers {
        judged(fixture, &header);
    }
    assert!(matches!(
        validate_bearer_token(None, &fixture.config),
        Ok(None)
    ));
});
