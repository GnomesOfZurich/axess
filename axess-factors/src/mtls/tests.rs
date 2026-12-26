//! tests for the mTLS SPIFFE X509-SVID resolver.
//!
//! Cert generation uses `rcgen` (dev-dep) so each test owns the SAN
//! content driving the assertion. Production cert trust is the
//! adopter's TLS terminator's job; these tests exercise the
//! parse-and-decompose contract only.

use super::*;
use axess_testing::signing_leaf_forms::{
    ExtensionForm, MAY_NOT_SIGN, MAY_SIGN, MAY_SIGN_NOT_IN_DER, frames, with_extension_behind,
};
use axess_testing::uri_name_forms::{in_der, not_in_der};
use rcgen::{CertificateParams, KeyPair, SanType};

fn sample_tenant() -> TenantId {
    TenantId::from_bytes([7u8; 16])
}

fn cert_with_san_uri(uri: &str) -> CertificateDer<'static> {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CertificateParams::new");
    params.subject_alt_names = vec![SanType::URI(uri.try_into().expect("Ia5String"))];
    let signing_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("KeyPair::generate_for");
    let cert = params.self_signed(&signing_key).expect("self_signed");
    cert.der().clone()
}

fn cert_with_no_san() -> CertificateDer<'static> {
    let params = CertificateParams::new(Vec::<String>::new()).expect("CertificateParams::new");
    let signing_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("KeyPair::generate_for");
    let cert = params.self_signed(&signing_key).expect("self_signed");
    cert.der().clone()
}

fn cert_with_dns_san_only() -> CertificateDer<'static> {
    let params =
        CertificateParams::new(vec!["host.example".to_string()]).expect("CertificateParams::new");
    let signing_key =
        KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("KeyPair::generate_for");
    let cert = params.self_signed(&signing_key).expect("self_signed");
    cert.der().clone()
}

#[test]
fn peek_spiffe_extracts_platform_shape() {
    let cert = cert_with_san_uri("spiffe://example.org/compute-worker/acme");
    let comps = peek_spiffe(&cert).expect("must extract SPIFFE components");
    assert_eq!(
        comps.workload_id.as_str(),
        "spiffe://example.org/compute-worker/acme"
    );
    assert_eq!(comps.trust_domain.as_str(), "example.org");
    assert_eq!(comps.service_name, "compute-worker");
    assert_eq!(comps.tenant_slug, "acme");
}

#[test]
fn peek_spiffe_rejects_cert_without_san() {
    let cert = cert_with_no_san();
    let err = peek_spiffe(&cert).expect_err("cert without SAN must reject");
    assert!(
        matches!(err, MtlsError::NoSan),
        "expected NoSan, got {err:?}"
    );
}

#[test]
fn peek_spiffe_rejects_san_without_spiffe_uri() {
    let cert = cert_with_dns_san_only();
    let err = peek_spiffe(&cert).expect_err("SAN with no SPIFFE URI must reject");
    assert!(
        matches!(err, MtlsError::NoSpiffeUri),
        "expected NoSpiffeUri, got {err:?}"
    );
}

#[test]
fn peek_spiffe_rejects_uri_san_without_spiffe_scheme() {
    let cert = cert_with_san_uri("https://example.com/compute-worker/acme");
    let err = peek_spiffe(&cert).expect_err("URI SAN without spiffe:// scheme must reject");
    assert!(
        matches!(err, MtlsError::NoSpiffeUri),
        "expected NoSpiffeUri, got {err:?}"
    );
}

#[test]
fn peek_spiffe_rejects_malformed_spiffe_uri() {
    // Starts with "spiffe://" so the SPIFFE-URI filter accepts it, but
    // the trust domain is invalid (empty path component).
    let cert = cert_with_san_uri("spiffe://");
    let err = peek_spiffe(&cert).expect_err("malformed SPIFFE URI must reject");
    assert!(
        matches!(err, MtlsError::Identity(IdentityError::InvalidSpiffeId(_))),
        "expected Identity(InvalidSpiffeId), got {err:?}"
    );
}

#[test]
fn peek_spiffe_rejects_extra_path_segments() {
    let cert = cert_with_san_uri("spiffe://example.org/region/compute-worker/acme");
    let err = peek_spiffe(&cert).expect_err("3-segment path must reject under platform shape");
    assert!(
        matches!(err, MtlsError::Identity(IdentityError::InvalidSpiffeId(_))),
        "expected Identity(InvalidSpiffeId), got {err:?}"
    );
}

/// An identifier that parses and is not the platform shape is quoted in the
/// refusal cut: a certificate names up to 2048 bytes of it.
#[test]
fn peek_spiffe_quotes_a_long_identifier_cut() {
    let cert = cert_with_san_uri(&format!(
        "spiffe://td.example/region/svc/{}",
        "a".repeat(1500)
    ));
    let err = peek_spiffe(&cert).expect_err("not the platform shape");
    let text = err.to_string();
    assert!(text.len() <= 256, "{} bytes: {text}", text.len());
    assert!(text.contains("spiffe://td.example/region/svc/"), "{text}");
    assert!(text.ends_with("..."), "the cut is marked: {text}");
}

/// The adopter's slug-to-tenant registry: only `acme` is known.
fn tenant_lookup() -> impl Fn(&str) -> Option<TenantId> + Send + Sync + 'static {
    |slug: &str| (slug == "acme").then(sample_tenant)
}

/// The tenant is the lookup's answer for the certificate's own slug; a slug
/// it does not know is refused.
#[tokio::test]
async fn an_unknown_tenant_slug_is_refused() {
    let cert = cert_with_san_uri("spiffe://example.org/compute-worker/stranger");
    let resolver = MtlsResolver::new(
        cert,
        TrustDomain::new("example.org").unwrap(),
        tenant_lookup(),
    );
    let err = resolver.resolve().await.expect_err("unknown slug");
    assert!(
        matches!(err, IdentityError::NotAuthenticated),
        "expected NotAuthenticated, got {err:?}"
    );
}

#[tokio::test]
async fn mtls_resolver_returns_workload_principal_on_match() {
    let cert = cert_with_san_uri("spiffe://example.org/compute-worker/acme");
    let resolver = MtlsResolver::new(
        cert,
        TrustDomain::new("example.org").unwrap(),
        tenant_lookup(),
    );
    let principal = resolver.resolve().await.expect("must resolve");
    match principal {
        Principal::Workload(w) => {
            assert_eq!(
                w.workload_id.as_str(),
                "spiffe://example.org/compute-worker/acme"
            );
            assert_eq!(w.trust_domain.as_str(), "example.org");
            assert_eq!(w.issuer, Issuer::Mtls);
            assert_eq!(w.tenant_id, sample_tenant());
            assert_eq!(w.tenant_slug, "acme");
            assert_eq!(w.service_name, "compute-worker");
            assert!(w.attributes.is_empty());
        }
        Principal::Human(_) => panic!("expected Workload, got Human"),
    }
}

#[tokio::test]
async fn mtls_resolver_rejects_trust_domain_mismatch() {
    // Cert presents `attacker.example`; resolver pins `example.org`.
    let cert = cert_with_san_uri("spiffe://attacker.example/compute-worker/acme");
    let resolver = MtlsResolver::new(
        cert,
        TrustDomain::new("example.org").unwrap(),
        tenant_lookup(),
    );
    let err = resolver
        .resolve()
        .await
        .expect_err("trust-domain mismatch must reject");
    assert!(
        matches!(err, IdentityError::InvalidSpiffeId(_)),
        "expected InvalidSpiffeId, got {err:?}"
    );
}

#[tokio::test]
async fn mtls_resolver_rejects_non_spiffe_cert() {
    let cert = cert_with_dns_san_only();
    let resolver = MtlsResolver::new(
        cert,
        TrustDomain::new("example.org").unwrap(),
        tenant_lookup(),
    );
    let err = resolver
        .resolve()
        .await
        .expect_err("DNS-only SAN must reject");
    // peek_spiffe returns MtlsError::NoSpiffeUri, which flattens to
    // NotAuthenticated through the trait surface.
    assert!(
        matches!(err, IdentityError::NotAuthenticated),
        "expected NotAuthenticated, got {err:?}"
    );
}

#[test]
fn issuer_mtls_wire_string_is_stable() {
    assert_eq!(Issuer::Mtls.as_str(), "mtls");
}

#[tokio::test]
async fn from_chain_takes_the_leaf_and_resolves() {
    let cert = cert_with_san_uri("spiffe://example.org/compute-worker/acme");
    // A realistic chain: leaf first, then an intermediate the resolver
    // must ignore. Picking the wrong element would resolve the wrong
    // SPIFFE ID, so assert on the identity rather than on success.
    let intermediate = cert_with_san_uri("spiffe://example.org/ca/intermediate");
    let chain: Vec<CertificateDer<'static>> = vec![cert, intermediate];

    let resolver = MtlsResolver::from_chain(
        &chain,
        TrustDomain::new("example.org").unwrap(),
        tenant_lookup(),
    )
    .expect("non-empty chain");

    match resolver.resolve().await.expect("must resolve") {
        Principal::Workload(w) => assert_eq!(
            w.workload_id.as_str(),
            "spiffe://example.org/compute-worker/acme"
        ),
        Principal::Human(_) => panic!("expected Workload, got Human"),
    }
}

#[test]
fn from_chain_rejects_an_empty_chain() {
    // `MtlsResolver` deliberately has no `Debug` (it holds a peer
    // certificate), so match rather than `expect_err`.
    match MtlsResolver::from_chain(
        &[],
        TrustDomain::new("example.org").unwrap(),
        tenant_lookup(),
    ) {
        Err(MtlsError::EmptyChain) => {}
        Err(other) => panic!("expected EmptyChain, got {other}"),
        Ok(_) => panic!("empty chain has no leaf"),
    }
}

fn cert_with(params: CertificateParams) -> CertificateDer<'static> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("KeyPair::generate_for");
    params.self_signed(&key).expect("self_signed").der().clone()
}

fn svid_params(uris: &[&str]) -> CertificateParams {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.subject_alt_names = uris
        .iter()
        .map(|u| SanType::URI((*u).try_into().expect("Ia5String")))
        .collect();
    params
}

#[test]
fn peek_spiffe_rejects_two_spiffe_uri_sans() {
    let cert = cert_with(svid_params(&[
        "spiffe://example.org/billing/acme",
        "spiffe://example.org/admin/acme",
    ]));
    let err = peek_spiffe(&cert).expect_err("two SPIFFE URIs are ambiguous");
    assert!(
        matches!(err, MtlsError::Identity(IdentityError::InvalidSpiffeId(_))),
        "{err:?}"
    );
}

#[test]
fn peek_spiffe_rejects_ca_leaf() {
    let mut params = svid_params(&["spiffe://example.org/billing/acme"]);
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let err = peek_spiffe(&cert_with(params)).expect_err("a CA is not a workload leaf");
    assert!(matches!(err, MtlsError::Identity(_)), "{err:?}");
}

#[test]
fn peek_spiffe_rejects_cert_sign_and_crl_sign_leaves() {
    for usage in [
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ] {
        let mut params = svid_params(&["spiffe://example.org/billing/acme"]);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature, usage];
        let err = peek_spiffe(&cert_with(params)).expect_err("signing usage must reject");
        assert!(matches!(err, MtlsError::Identity(_)), "{err:?}");
    }
}

#[test]
fn peek_spiffe_accepts_a_digital_signature_leaf() {
    let mut params = svid_params(&["spiffe://example.org/billing/acme"]);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    assert!(peek_spiffe(&cert_with(params)).is_ok());
}

/// X509-SVID standard, section 5.2: an SVID with more than one URI SAN is
/// rejected, whatever the scheme of the other name and wherever it stands.
#[test]
fn peek_spiffe_rejects_a_second_uri_san_of_any_scheme() {
    for uris in [
        [
            "spiffe://example.org/billing/acme",
            "https://billing.example.com/",
        ],
        [
            "https://billing.example.com/",
            "spiffe://example.org/billing/acme",
        ],
        ["spiffe://example.org/billing/acme", "urn:example:billing"],
    ] {
        let cert = cert_with(svid_params(&uris));
        let err = peek_spiffe(&cert).expect_err("two URI names are ambiguous");
        assert!(
            matches!(err, MtlsError::Identity(IdentityError::InvalidSpiffeId(_))),
            "{uris:?}: {err:?}"
        );
    }
}

/// A certificate whose subject alternative name holds `names` as they are.
fn cert_with_names_written(names: &[u8]) -> CertificateDer<'static> {
    let length = u8::try_from(names.len()).expect("a short list of names");
    let mut value = vec![0x30];
    if length > 0x7F {
        value.push(0x81);
    }
    value.push(length);
    value.extend_from_slice(names);
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
        &[2, 5, 29, 17],
        value,
    )];
    cert_with(params)
}

/// A certificate is DER (RFC 5280, section 4.1), which has one spelling of a
/// name. A reader that takes DER alone does not see the others as a URI, so
/// a name in one of them is nobody's identity.
#[test]
fn a_uri_name_in_another_spelling_than_der_is_refused() {
    let id = "spiffe://example.org/billing/acme";
    let read = peek_spiffe(&cert_with_names_written(&in_der(id))).expect("the form of DER");
    assert_eq!(read.workload_id.as_str(), id);
    for form in not_in_der(id) {
        let read = peek_spiffe(&cert_with_names_written(&form.bytes));
        assert!(
            matches!(read, Err(MtlsError::CertParse(_))),
            "{}: {read:?}",
            form.name
        );
    }
}

/// The parser reads a URI that is not text as no URI: a second one of that
/// kind is a second name all the same.
#[test]
fn a_second_uri_name_that_is_not_text_is_refused() {
    let genuine = in_der("spiffe://example.org/billing/acme");
    let unreadable = [0x86, 0x04, b'a', b':', b'b', 0xFF];
    for names in [
        [genuine.as_slice(), &unreadable].concat(),
        [unreadable.as_slice(), &genuine].concat(),
    ] {
        let read = peek_spiffe(&cert_with_names_written(&names));
        assert!(matches!(read, Err(MtlsError::CertParse(_))), "{read:?}");
    }
}

/// A name past 127 bytes has its length in the long form in DER as well.
#[test]
fn a_long_uri_name_is_read() {
    let id = format!("spiffe://example.org/{}/acme", "b".repeat(120));
    let header = [0x86, 0x81, u8::try_from(id.len()).expect("under 256 bytes")];
    for cert in [
        cert_with_san_uri(&id),
        cert_with_names_written(&[&header, id.as_bytes()].concat()),
    ] {
        let read = peek_spiffe(&cert).expect("a genuine name");
        assert_eq!(read.workload_id.as_str(), id);
    }
}

/// The shared check on the bytes of the extension alone: only a URI is held
/// to its spelling, wherever it stands, and bytes that are no list of names
/// are refused.
#[test]
fn only_a_uri_name_is_held_to_the_spelling_of_der() {
    let dns = [0x82, 0x01, b'a'];
    let uri = [0x86, 0x03, b'b', b':', b'c'];
    let padded = [0x86, 0x81, 0x03, b'b', b':', b'c'];
    let listed = |names: &[&[u8]]| {
        let names = names.concat();
        let length = u8::try_from(names.len()).expect("a short list");
        refuse_other_spellings(&[&[0x30, length], names.as_slice()].concat())
    };
    assert!(listed(&[]).is_ok());
    assert!(listed(&[&dns, &uri, &dns]).is_ok());
    assert!(listed(&[&[0x82, 0x81, 0x01, b'a'], &uri]).is_ok());
    assert!(listed(&[&dns, &uri, &padded]).is_err());
    assert!(listed(&[&padded, &uri]).is_err());
    assert!(listed(&[&uri, &[0x86, 0x05, b'b']]).is_err());
    assert!(refuse_other_spellings(&[]).is_err());
}

/// The certificate of a workload that holds the extension `form` as it is.
fn cert_with_extension(form: &ExtensionForm) -> CertificateDer<'static> {
    let mut params = svid_params(&["spiffe://example.org/billing/acme"]);
    params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
        &form.oid,
        form.value.to_vec(),
    )];
    cert_with(params)
}

/// A leaf that may sign certificates or revocation lists is no workload's,
/// and one that says so in a form DER does not have is refused as well: some
/// reader takes it for an authority.
#[test]
fn a_leaf_that_may_sign_is_refused_in_every_spelling() {
    for form in MAY_NOT_SIGN {
        let read = peek_spiffe(&cert_with_extension(&form));
        assert!(read.is_ok(), "{}: {read:?}", form.name);
    }
    for form in MAY_SIGN {
        let read = peek_spiffe(&cert_with_extension(&form));
        assert!(
            matches!(read, Err(MtlsError::Identity(_))),
            "{}: {read:?}",
            form.name
        );
    }
    let read: Vec<_> = MAY_SIGN_NOT_IN_DER
        .iter()
        .filter(|form| peek_spiffe(&cert_with_extension(form)).is_ok())
        .map(|form| form.name)
        .collect();
    assert!(read.is_empty(), "read as a workload's: {read:?}");
}

/// An extension whose identifier is not as DER writes it is one a lenient
/// reader finds and this one does not, so the certificate is refused.
#[test]
fn an_extension_under_another_spelling_of_its_identifier_is_refused() {
    // 147 is written 81 13; 80 13 is 19, basic constraints, in a byte more.
    let form = ExtensionForm {
        name: "basic constraints",
        oid: [2, 5, 29, 147],
        value: &[0x30, 0x03, 0x01, 0x01, 0xFF],
    };
    let cert = cert_with_extension(&form);
    assert!(peek_spiffe(&cert).is_ok(), "an extension nobody knows");
    let mut written = cert.to_vec();
    let at = written
        .windows(4)
        .position(|bytes| bytes == [0x55, 0x1D, 0x81, 0x13])
        .expect("the identifier");
    written[at + 2] = 0x80;
    let read = peek_spiffe(&CertificateDer::from(written));
    assert!(matches!(read, Err(MtlsError::CertParse(_))), "{read:?}");
}

/// The frame around the two extensions is held to DER like their values: a
/// leaf that may sign is refused whatever stands around the words that say so.
#[test]
fn a_leaf_that_may_sign_is_refused_in_every_frame() {
    let bare = cert_with_san_uri("spiffe://example.org/billing/acme");
    let taken = |extension: &[u8]| {
        peek_spiffe(&CertificateDer::from(with_extension_behind(
            &bare, extension,
        )))
        .is_ok()
    };
    const NONE: [&[u8]; 2] = [&[0x30, 0x00], &[0x03, 0x02, 0x07, 0x80]];
    const SIGNS: [&[u8]; 2] = [&[0x30, 0x03, 0x01, 0x01, 0xFF], &[0x03, 0x02, 0x02, 0x04]];
    let mut read = Vec::new();
    for ((oid, none), signs) in [[0x55, 0x1D, 0x13], [0x55, 0x1D, 0x0F]]
        .iter()
        .zip(NONE)
        .zip(SIGNS)
    {
        let harmless = frames(oid, none, none).into_iter();
        let harmless: Vec<_> = harmless
            .filter(|(_, form)| taken(form))
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            harmless,
            ["DER", "critical written out as false"],
            "{oid:?}"
        );
        let forms = frames(oid, signs, none);
        read.extend(
            forms
                .into_iter()
                .filter(|(_, form)| taken(form))
                .map(|(name, _)| (oid, name)),
        );
    }
    assert!(read.is_empty(), "taken for a workload's: {read:?}");
}
