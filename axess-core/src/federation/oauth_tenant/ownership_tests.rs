//! The parts of the ownership proofs a registration does not show on its
//! own: what an attestation names and covers, how long it holds, which
//! attestation the operator's proof accepts, which client counts as public,
//! how a refusal reads, and which of a tenant's proofs are asked.

use super::directory_tests;
use super::*;
use crate::authn::ids::testing::{tenant, user};
use axess_clock::testing::MockClock;
use axess_factors::FactorSecret;
use axess_factors::client_assertion::SignerSpec;
use axess_factors::egress::EgressPolicy;
use axess_rng::SystemRng;

const ISSUER: &str = "https://idp.example";

/// Acme's `sso` record for `client-x` at [`ISSUER`], on a client secret.
fn record() -> TenantOAuthProviderRecord {
    directory_tests::record("acme", ISSUER, "client-x", directory_tests::secret())
}

/// The operator's attestation of [`record`] with an empty credential, as
/// the claims below open it, made at the reference time the claims' clock
/// reads.
fn attestation(purpose: OwnershipPurpose) -> OwnershipAttestation {
    attestation_at(purpose, MockClock::reference_time())
}

fn attestation_at(
    purpose: OwnershipPurpose,
    made_at: axess_clock::Timestamp,
) -> OwnershipAttestation {
    OwnershipAttestation::recorded(user("operator"), &record(), "", purpose, made_at)
}

fn claim<'a>(
    record: &'a TenantOAuthProviderRecord,
    credential: &'a str,
    purpose: OwnershipPurpose,
    attestation: Option<&'a OwnershipAttestation>,
) -> OwnershipClaim<'a> {
    OwnershipClaim {
        record,
        credential,
        purpose,
        attestation,
        egress: EgressPolicy::screened_allowing_loopback_http(),
        clock: Arc::new(MockClock::at_reference()),
        rng: Arc::new(SystemRng),
    }
}

/// A proof that refuses, naming itself.
struct Refuses(&'static str);

impl ClientOwnershipProof for Refuses {
    fn prove<'a>(&'a self, _: &'a OwnershipClaim<'a>) -> OwnershipFuture<'a> {
        Box::pin(std::future::ready(Err(refusal(self.0))))
    }
}

/// A proof that holds, naming itself.
struct Holds(&'static str);

impl ClientOwnershipProof for Holds {
    fn prove<'a>(&'a self, _: &'a OwnershipClaim<'a>) -> OwnershipFuture<'a> {
        Box::pin(std::future::ready(Ok(OwnershipProven::Other {
            proof: self.0.to_string(),
        })))
    }
}

fn refusal(proof: &str) -> OwnershipRefused {
    OwnershipRefused::Other {
        proof: proof.to_string(),
        reason: "refused".to_string(),
    }
}

#[test]
fn an_attestation_names_the_operator_tenant_provider_pair_and_write() {
    let made = attestation(OwnershipPurpose::HandOver);
    assert_eq!(made.operator(), &user("operator"));
    assert_eq!(made.tenant(), &tenant("acme"));
    assert_eq!(made.name(), "sso");
    assert_eq!(made.issuer(), ISSUER);
    assert_eq!(made.client_id(), "client-x");
    assert_eq!(made.redirect_url(), record().redirect_url);
    assert_eq!(made.purpose(), OwnershipPurpose::HandOver);
    assert_eq!(made.made_at(), MockClock::reference_time());
    assert_eq!(
        attestation(OwnershipPurpose::Register).purpose(),
        OwnershipPurpose::Register
    );
}

#[test]
fn an_attestation_attests_only_the_record_whose_names_and_redirect_it_carries() {
    let made = attestation(OwnershipPurpose::Register);
    assert!(made.attests(&record(), ""));

    let mut other_tenant = record();
    other_tenant.tenant_id = tenant("beta");
    let mut other_name = record();
    other_name.name = "other".into();
    let mut other_issuer = record();
    other_issuer.issuer = "https://other.example".into();
    let mut other_client = record();
    other_client.client_id = "client-y".into();
    let mut other_redirect = record();
    other_redirect.redirect_url = "https://other.example/callback".into();
    for (what, other) in [
        ("tenant", other_tenant),
        ("name", other_name),
        ("issuer", other_issuer),
        ("client id", other_client),
        ("redirect URL", other_redirect),
    ] {
        assert!(!made.attests(&other, ""), "another {what} is not attested");
    }
}

#[test]
fn an_attestation_attests_only_the_credential_it_was_made_with() {
    let made = OwnershipAttestation::recorded(
        user("operator"),
        &record(),
        "s3cret",
        OwnershipPurpose::Register,
        MockClock::reference_time(),
    );
    assert!(made.attests(&record(), "s3cret"));
    for other in ["", "s3creT", "s3cret ", "another secret"] {
        assert!(
            !made.attests(&record(), other),
            "{other:?} is not the attested credential"
        );
    }
}

#[test]
fn an_attestations_debug_leaves_the_credential_out() {
    let made = OwnershipAttestation::recorded(
        user("operator"),
        &record(),
        "s3cret",
        OwnershipPurpose::Register,
        MockClock::reference_time(),
    );
    let shown = format!("{made:?}");
    assert!(shown.contains("redirect_url"), "{shown}");
    assert!(!shown.contains("credential"), "{shown}");
    assert!(!shown.contains("s3cret"), "{shown}");
}

#[tokio::test]
async fn the_operator_proof_holds_for_fifteen_minutes_and_a_minute_ahead() {
    let held = record();
    let now = MockClock::reference_time();
    let minutes = |m: i32| axess_clock::SignedDuration::minutes(m);
    let second = axess_clock::SignedDuration::seconds(1);
    let fifteen_and_a_second = minutes(15).checked_add(second).unwrap();
    for (made_at, holds) in [
        (now, true),
        (now.checked_sub(minutes(15)).unwrap(), true),
        (now.checked_add(minutes(1)).unwrap(), true),
        (now.checked_sub(fifteen_and_a_second).unwrap(), false),
        (
            now.checked_add(minutes(1))
                .unwrap()
                .checked_add(second)
                .unwrap(),
            false,
        ),
    ] {
        let attested = attestation_at(OwnershipPurpose::Register, made_at);
        let verdict = OperatorAttestation
            .prove(&claim(
                &held,
                "",
                OwnershipPurpose::Register,
                Some(&attested),
            ))
            .await;
        let expected = if holds {
            Ok(OwnershipProven::Attested {
                operator: user("operator"),
            })
        } else {
            Err(OwnershipRefused::AttestationExpired)
        };
        assert_eq!(verdict, expected, "made at {made_at:?}");
    }
}

#[tokio::test]
async fn the_operator_proof_holds_for_the_record_and_write_attested_only() {
    let held = record();
    let register = attestation(OwnershipPurpose::Register);

    let proven = OperatorAttestation
        .prove(&claim(
            &held,
            "",
            OwnershipPurpose::Register,
            Some(&register),
        ))
        .await;
    assert_eq!(
        proven,
        Ok(OwnershipProven::Attested {
            operator: user("operator")
        })
    );

    let for_another_write = OperatorAttestation
        .prove(&claim(
            &held,
            "",
            OwnershipPurpose::HandOver,
            Some(&register),
        ))
        .await;
    assert_eq!(
        for_another_write,
        Err(OwnershipRefused::AttestedForAnotherPurpose {
            attested: OwnershipPurpose::Register,
            write: OwnershipPurpose::HandOver,
        })
    );

    let for_another_credential = OperatorAttestation
        .prove(&claim(
            &held,
            "s3cret",
            OwnershipPurpose::Register,
            Some(&register),
        ))
        .await;
    assert_eq!(for_another_credential, Err(OwnershipRefused::NotAttested));

    let mut another = record();
    another.client_id = "client-y".into();
    let for_another_record = OperatorAttestation
        .prove(&claim(
            &another,
            "",
            OwnershipPurpose::Register,
            Some(&register),
        ))
        .await;
    assert_eq!(for_another_record, Err(OwnershipRefused::NotAttested));

    let none = OperatorAttestation
        .prove(&claim(&held, "", OwnershipPurpose::Register, None))
        .await;
    assert_eq!(none, Err(OwnershipRefused::NotAttested));
}

#[test]
fn a_public_client_is_a_secret_record_with_an_empty_credential() {
    let secret = record();
    assert!(claim(&secret, "", OwnershipPurpose::Register, None).is_public_client());
    assert!(!claim(&secret, "s3cret", OwnershipPurpose::Register, None).is_public_client());

    let mut keyed = record();
    keyed.credential = TenantClientCredential::PrivateKeyJwt {
        key_pem: FactorSecret::Plain(String::new().into()),
        signer: SignerSpec::new(jsonwebtoken::Algorithm::RS256),
    };
    assert!(
        !claim(&keyed, "", OwnershipPurpose::Register, None).is_public_client(),
        "a key record is not public, whatever its key"
    );
}

#[test]
fn a_purpose_reads_as_the_name_an_audit_row_carries() {
    assert_eq!(OwnershipPurpose::Register.as_str(), "register");
    assert_eq!(OwnershipPurpose::HandOver.as_str(), "hand_over");
    assert_eq!(OwnershipPurpose::Register.to_string(), "register");
    assert_eq!(OwnershipPurpose::HandOver.to_string(), "hand_over");
}

#[test]
fn every_refusal_is_named_in_order_when_none_holds() {
    let text = OwnershipRefused::NoneHeld(vec![refusal("first"), refusal("second")]).to_string();
    assert_eq!(
        text,
        "no accepted proof holds: first: refused; second: refused"
    );
}

#[tokio::test]
async fn a_single_refusal_is_returned_as_itself() {
    let held = record();
    let proofs = OwnershipProofs::accept(Refuses("only"));
    let verdict = proofs
        .prove(&claim(&held, "s3cret", OwnershipPurpose::Register, None))
        .await;
    assert_eq!(verdict, Err(refusal("only")));
}

#[tokio::test]
async fn the_proofs_are_tried_in_order_and_every_refusal_is_kept() {
    let held = record();
    let refusing = OwnershipProofs::accept(Refuses("first")).or_accept(Refuses("second"));
    let verdict = refusing
        .prove(&claim(&held, "s3cret", OwnershipPurpose::Register, None))
        .await;
    assert_eq!(
        verdict,
        Err(OwnershipRefused::NoneHeld(vec![
            refusal("first"),
            refusal("second")
        ]))
    );

    let holding = OwnershipProofs::accept(Refuses("first")).or_accept(Holds("second"));
    let verdict = holding
        .prove(&claim(&held, "s3cret", OwnershipPurpose::Register, None))
        .await;
    assert_eq!(
        verdict,
        Ok(OwnershipProven::Other {
            proof: "second".into()
        })
    );
}

#[tokio::test]
async fn a_tenant_named_is_asked_its_own_proofs_and_every_other_the_shared_ones() {
    let proofs = OwnershipProofs::accept(Holds("shared"))
        .for_tenant(tenant("acme"), Refuses("acme's own"))
        .for_tenant(tenant("acme"), Holds("acme's second"))
        .for_tenant(tenant("gamma"), Refuses("gamma's own"));

    let acme = record();
    let verdict = proofs
        .prove(&claim(&acme, "s3cret", OwnershipPurpose::Register, None))
        .await;
    assert_eq!(
        verdict,
        Ok(OwnershipProven::Other {
            proof: "acme's second".into()
        })
    );

    let mut gamma = record();
    gamma.tenant_id = tenant("gamma");
    let verdict = proofs
        .prove(&claim(&gamma, "s3cret", OwnershipPurpose::Register, None))
        .await;
    assert_eq!(
        verdict,
        Err(refusal("gamma's own")),
        "a tenant whose own proofs all refuse is not asked the shared ones"
    );

    let mut beta = record();
    beta.tenant_id = tenant("beta");
    let verdict = proofs
        .prove(&claim(&beta, "s3cret", OwnershipPurpose::Register, None))
        .await;
    assert_eq!(
        verdict,
        Ok(OwnershipProven::Other {
            proof: "shared".into()
        })
    );
}

#[test]
fn the_proofs_debug_as_counts_only() {
    let proofs = OwnershipProofs::accept(Holds("a"))
        .or_accept(Refuses("b"))
        .for_tenant(tenant("acme"), Holds("c"));
    assert_eq!(
        format!("{proofs:?}"),
        "OwnershipProofs { every_tenant: 2, by_tenant: 1 }"
    );
}
