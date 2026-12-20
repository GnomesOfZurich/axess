//! Resolving a JWT-SVID that names no key (`kid`) against trust bundles of
//! 1, 4 and 16 RSA keys.
//!
//! The JWT-SVID standard makes `kid` optional, so a token without one is
//! tried against each key of its trust domain's set. This bench times the
//! whole resolve a workload's request pays for such a token: the length
//! check, the header read, the signature checks against each key until one
//! verifies, and the claim mapping. The signing key is the last of the set,
//! so every key is tried.
//!
//! # Running
//!
//! ```bash
//! cargo bench -p axess-factors --features jwt-svid,jwt-rust-crypto --bench keyless_verify
//! ```
//!
//! Setup (key generation, signing) runs once, outside the timed loop.

use std::hint::black_box;
use std::sync::{Arc, RwLock};

use axess_factors::jwt::encode;
use axess_factors::jwt::svid::JwtSvidResolver;
use axess_factors::jwt::verifier::JwtVerifier;
use axess_identity::{PrincipalResolver, TrustDomain};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;

const ISSUER: &str = "https://idp.example.org";
const AUDIENCE: &str = "example-api";
const SUBJECT: &str = "spiffe://example.org/compute-worker/acme";
const TENANT: &str = "00000000-0000-4000-8000-000000000abc";

/// A set of `size` RSA keys, and the PKCS#1 DER of the last one's private key.
fn key_set(size: usize) -> (JwkSet, Vec<u8>) {
    let mut rng = getrandom::SysRng;
    let mut keys = Vec::with_capacity(size);
    let mut last_der = Vec::new();
    for index in 0..size {
        let private_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
        let public_key = private_key.to_public_key();
        keys.push(serde_json::json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": format!("bench-key-{index}"),
            "n": URL_SAFE_NO_PAD.encode(public_key.n_bytes()),
            "e": URL_SAFE_NO_PAD.encode(public_key.e_bytes()),
        }));
        last_der = private_key
            .to_pkcs1_der()
            .expect("PKCS1 DER encode")
            .as_bytes()
            .to_vec();
    }
    let jwks: JwkSet =
        serde_json::from_value(serde_json::json!({ "keys": keys })).expect("JwkSet parse");
    (jwks, last_der)
}

/// A JWT-SVID with no `kid`, signed by `der`.
fn keyless_token(der: &[u8]) -> String {
    let now = axess_clock::testing::MockClock::reference_time().unix_seconds();
    let claims = serde_json::json!({
        "iss": ISSUER,
        "sub": SUBJECT,
        "aud": AUDIENCE,
        "exp": now + 3600,
        "iat": now,
        "tid": TENANT,
    });
    let header = Header::new(Algorithm::RS256);
    encode(&header, &claims, &EncodingKey::from_rsa_der(der)).expect("JWT encode")
}

fn bench_keyless_resolve(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let trust_domain = TrustDomain::new("example.org").expect("trust domain");
    let mut group = c.benchmark_group("keyless_jwt_svid_resolve");
    for size in [1_usize, 4, 16] {
        let (jwks, der) = key_set(size);
        let token = keyless_token(&der);
        let verifier = Arc::new(
            JwtVerifier::new(Arc::new(RwLock::new(jwks)))
                .with_clock(Arc::new(axess_clock::testing::MockClock::at_reference()))
                .with_issuer(ISSUER)
                .with_audience(AUDIENCE),
        );
        // The token must resolve, or the bench would time a refusal.
        runtime
            .block_on(
                JwtSvidResolver::new(verifier.clone(), trust_domain.clone(), token.clone())
                    .without_tenant_cross_check()
                    .resolve(),
            )
            .expect("the bench token resolves");
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, _| {
            b.iter(|| {
                let resolver = JwtSvidResolver::new(
                    verifier.clone(),
                    trust_domain.clone(),
                    black_box(token.clone()),
                )
                .without_tenant_cross_check();
                black_box(runtime.block_on(resolver.resolve()))
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_keyless_resolve);
criterion_main!(benches);
