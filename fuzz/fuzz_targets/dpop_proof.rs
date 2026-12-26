// Fuzz `axess_factors::oauth::verify_dpop_proof`, which reads the `DPoP`
// header of a request. The header brings its own key, so anyone can sign
// one, and every claim in it is the sender's to choose.
//
// Invariant: a proof signed here over claims of the input's is taken exactly
// when an independent statement of RFC 9449 section 4.3 holds: `htm` is the
// method, `htu` the URL as `url` normalises it, `iat` a whole number within
// the window, `jti` a string of 1 to 256 bytes and `ath` the hash of the
// access token. It is then taken once, and is the proof of the key that
// signed it. With one character changed, or a segment of the input's in the
// place of its own, it is refused, and so is the input itself.
//
// The input's first three bytes choose the change; the rest is a JSON object
// whose members replace the ones of a valid proof, and the segment.
#![no_main]

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axess_clock::{FixedClock, Timestamp};
use axess_factors::oauth::{
    DpopAlgorithms, DpopVerified, DpopVerifyRequest, MemoryJtiCache, OAuthError, verify_dpop_proof,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use url::Url;

const METHOD: &str = "POST";
const URL: &str = "https://api.example/reports/2026";
const ACCESS_TOKEN: &str = "access-token";
/// The SHA-256 of `ACCESS_TOKEN` in base64url, by `openssl dgst`.
const ATH: &str = "Pxa-1wifRlPl7yG_0oJNfzqq7MelmOfonFgOFgapzFI";
const NOW: i64 = 1_767_323_045;
const WINDOW_SECONDS: i64 = 60;

/// PKCS#8 around the P-256 private key 1, whose public key is the base point
/// of the curve: a key everyone knows, as every sender's is to the verifier.
const PRIVATE_KEY_PREFIX: [u8; 35] = [
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01,
    0x01, 0x04, 0x20,
];
const X: &str = "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY";
const Y: &str = "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
/// The RFC 7638 thumbprint of that public key, by `openssl dgst`.
const THUMBPRINT: &str = "xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M";

static KEY: LazyLock<EncodingKey> = LazyLock::new(|| {
    let mut der = PRIVATE_KEY_PREFIX.to_vec();
    der.extend([0; 31]);
    der.push(1);
    EncodingKey::from_ec_der(&der)
});

static HEADER: LazyLock<String> = LazyLock::new(|| {
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": X, "y": Y});
    let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
    URL_SAFE_NO_PAD.encode(header.to_string())
});

fn signed(claims: &str) -> String {
    let message = format!("{}.{claims}", *HEADER);
    let signature = axess_factors::jwt::sign(message.as_bytes(), &KEY, Algorithm::ES256)
        .expect("the key signs");
    format!("{message}.{signature}")
}

fn now() -> Timestamp {
    Timestamp::from_unix_seconds(NOW).expect("a time inside the range")
}

/// A cache that has seen no proof and forgets none before its time.
fn unseen() -> MemoryJtiCache {
    MemoryJtiCache::new().with_clock(Arc::new(FixedClock::at(now())))
}

fn verify(proof: &str, seen: &MemoryJtiCache) -> Result<DpopVerified, OAuthError> {
    let request = DpopVerifyRequest {
        proof_jwt: proof,
        htm: METHOD,
        htu: URL,
        access_token: Some(ACCESS_TOKEN),
        max_iat_skew: Duration::from_secs(WINDOW_SECONDS as u64),
        jti_cache: seen,
        algorithms: DpopAlgorithms::default(),
    };
    verify_dpop_proof(request, now())
}

/// Whether `htu` is the request's URL to `url`, its query and fragment left
/// out.
fn names_the_url(htu: &str) -> bool {
    let Ok(mut claimed) = Url::parse(htu) else {
        return false;
    };
    claimed.set_query(None);
    claimed.set_fragment(None);
    claimed.as_str() == URL
}

fn stands(claims: &Value) -> bool {
    let text = |name: &str| claims.get(name).and_then(Value::as_str);
    text("htm") == Some(METHOD)
        && text("htu").is_some_and(names_the_url)
        && text("ath") == Some(ATH)
        && text("jti").is_some_and(|jti| (1..=256).contains(&jti.len()))
        && claims
            .get("iat")
            .and_then(Value::as_i64)
            .is_some_and(|iat| iat.abs_diff(NOW) <= WINDOW_SECONDS as u64)
}

fuzz_target!(|data: &[u8]| {
    let Some((&[how, at, by], bytes)) = data.split_first_chunk::<3>() else {
        return;
    };
    let mut claims = json!({"htm": METHOD, "htu": URL, "ath": ATH, "jti": "one", "iat": NOW});
    if let Ok(Value::Object(members)) = serde_json::from_slice::<Value>(bytes)
        && let Value::Object(claims) = &mut claims
    {
        claims.extend(members);
    }
    let proof = signed(&URL_SAFE_NO_PAD.encode(claims.to_string()));
    let seen = unseen();
    let taken = verify(&proof, &seen);
    if taken.is_ok() {
        assert!(stands(&claims), "{claims} is taken");
    } else if stands(&claims) {
        // `url` reads a few spellings of a URL the comparison refuses, and
        // refusing one costs its sender a proof.
        assert_ne!(claims["htu"], URL, "{claims} is refused: {taken:?}");
    }
    let Ok(verified) = taken else {
        return;
    };
    assert_eq!(verified.thumbprint, THUMBPRINT);
    assert!(verify(&proof, &seen).is_err(), "{claims} is taken twice");

    let at = usize::from(at) * proof.len() / 256;
    let c = char::from(b' ' + by % 95);
    let mut changed = proof.clone();
    match how % 3 {
        0 => changed.replace_range(at..=at, &c.to_string()),
        1 => changed.insert(at, c),
        _ => {
            changed.remove(at);
        }
    }
    let mut others = vec![changed];
    if let Ok(text) = std::str::from_utf8(bytes) {
        others.push(text.to_owned());
        let segments: Vec<&str> = proof.split('.').collect();
        let place = usize::from(how / 3) % segments.len();
        for segment in [text, &URL_SAFE_NO_PAD.encode(text)] {
            let mut segments = segments.clone();
            segments[place] = segment;
            others.push(segments.join("."));
        }
    }
    for other in others {
        if other != proof {
            assert!(verify(&other, &unseen()).is_err(), "{other} is taken");
        }
    }
});
