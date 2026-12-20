//! An RSA client assertion signs whichever `jsonwebtoken` crypto provider
//! is in place, and whoever installed it.
//!
//! A build with both backends compiled may have RustCrypto's provider or
//! aws-lc's in place, installed by axess or by the application before
//! axess. The provider is a process-wide setting fixed by the first
//! install, so each case here runs in a process of its own: the test
//! re-runs this binary with only itself selected and a variable naming it,
//! and the child runs the case as the first thing the process does.

#![cfg(all(
    feature = "jwt-aws-lc",
    feature = "jwt-rust-crypto",
    any(feature = "oauth", feature = "outbound-oauth")
))]

use axess_clock::Timestamp;
use axess_clock::testing::MockClock;
use axess_factors::client_assertion::ClientAssertionSigner;
use axess_factors::client_assertion::SignerSpec;
use axess_rng::testing::MockRng;
use jsonwebtoken::Algorithm;
use std::process::Command;

/// The variable that tells a re-run of this binary which case it is.
const CASE: &str = "AXESS_CLIENT_ASSERTION_PROVIDER_CASE";

/// Run `case` in a fresh process: in the parent, re-run this binary with
/// only `name` selected and `CASE` set to it, and require that run to pass;
/// in that child, run `case`.
fn in_own_process(name: &str, case: fn()) {
    if std::env::var(CASE).as_deref() == Ok(name) {
        case();
        return;
    }
    let exe = std::env::current_exe().expect("the test binary's path");
    let output = Command::new(exe)
        .args([name, "--exact", "--test-threads=1", "--nocapture"])
        .env(CASE, name)
        .output()
        .expect("the test binary re-runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{name} failed in its own process:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The child must have run the case, not filtered it out.
    assert!(stdout.contains("1 passed"), "{name} did not run:\n{stdout}");
}

/// A PKCS#1 RSA private key PEM, made fresh.
fn rsa_pem() -> String {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)
        .expect("rsa key")
        .to_pkcs1_pem(Default::default())
        .expect("pkcs1")
        .to_string()
}

/// Mint one assertion with `signer`, on a fixed clock and seeded RNG.
fn mints(signer: &ClientAssertionSigner) -> bool {
    let clock = MockClock::at(Timestamp::from_unix_seconds(1_700_000_000).expect("time"));
    let rng = MockRng::new(7);
    signer
        .mint("https://idp.example.org/token", &clock, &rng)
        .is_ok()
}

/// The application installs RustCrypto's provider before axess installs
/// its own: an RSA signer built through every constructor signs there, in
/// `rsa` 0.10.0.
#[test]
fn rsa_signs_where_the_application_installed_rust_crypto_first() {
    in_own_process(
        "rsa_signs_where_the_application_installed_rust_crypto_first",
        || {
            jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER
                .install_default()
                .expect("the first install in this process");
            let pem = rsa_pem();
            let key = {
                use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
                rsa::PrivateKey::from_pkcs1_pem(&pem)
                    .expect("the key just made")
                    .to_pkcs1_der()
                    .expect("pkcs1")
                    .as_bytes()
                    .to_vec()
            };
            for algorithm in [Algorithm::RS256, Algorithm::PS256] {
                let signers = [
                    ClientAssertionSigner::from_pem("c", &pem, algorithm),
                    ClientAssertionSigner::from_spec("c", &pem, &SignerSpec::new(algorithm)),
                    ClientAssertionSigner::new(
                        "c",
                        jsonwebtoken::EncodingKey::from_rsa_der(&key),
                        algorithm,
                    ),
                ];
                for signer in signers {
                    assert!(mints(&signer.expect("an RSA signer")), "{algorithm:?}");
                }
            }
        },
    );
}

/// Nothing installed a provider before axess: axess installs aws-lc, and an
/// RSA signer signs there.
#[test]
fn rsa_signs_where_axess_installed_aws_lc() {
    in_own_process("rsa_signs_where_axess_installed_aws_lc", || {
        let pem = rsa_pem();
        for algorithm in [Algorithm::RS256, Algorithm::PS256] {
            let signer =
                ClientAssertionSigner::from_pem("c", &pem, algorithm).expect("an RSA signer");
            assert!(mints(&signer));
        }
    });
}

/// The application installs `jsonwebtoken`'s own aws-lc provider before
/// axess does, and an RSA signer signs there.
#[test]
fn rsa_signs_where_the_application_installed_aws_lc_first() {
    in_own_process(
        "rsa_signs_where_the_application_installed_aws_lc_first",
        || {
            jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER
                .install_default()
                .expect("the first install in this process");
            let pem = rsa_pem();
            for algorithm in [Algorithm::RS256, Algorithm::PS256] {
                let signer =
                    ClientAssertionSigner::from_pem("c", &pem, algorithm).expect("an RSA signer");
                assert!(mints(&signer));
            }
        },
    );
}
