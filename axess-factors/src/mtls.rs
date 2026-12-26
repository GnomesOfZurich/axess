//! mTLS SPIFFE X509-SVID resolver over a rustls peer-cert chain (`mtls`
//! feature).
//!
//! Implements [`PrincipalResolver`] over the leaf client certificate
//! presented during the mTLS handshake. Returns [`Principal::Workload`]
//! when the certificate's `Subject Alternative Name` contains a SPIFFE
//! URI (`spiffe://<trust_domain>/...`) and the trust domain matches the
//! pinned expectation.
//!
//! # Trust domains and the root store
//!
//! This module checks that the certificate's trust domain equals the one
//! pinned in [`MtlsResolver`]. It does not validate the chain: the TLS
//! terminator does. The terminator's client-certificate root store must
//! therefore hold only the CA bundle of the pinned trust domain. A root
//! store that mixes the bundles of several trust domains lets any of those
//! authorities mint a certificate that chains correctly, so keep one
//! resolver and one root store per trust domain, or verify per trust
//! domain bundle in the terminator. A leaf with more than one SPIFFE URI
//! SAN, or one that may sign certificates, is refused.
//!
//! # Wiring expectations
//!
//! The chain reaches this resolver from the edge of the axess stack, which
//! takes it from one of two sources: the connect info of a TLS acceptor in
//! process (`Edge::peer_certificates`), or the header of a terminator in
//! front (`Edge::supplied_certificates`). A handler or a gate reads it as
//! `PeerCertificates`, and a certificate workload step receives it as a
//! slice. Per request, build an [`MtlsResolver`] from that chain (the
//! expected trust domain and a slug → [`TenantId`]
//! lookup beside it) with [`MtlsResolver::from_chain`], and call
//! `resolve().await`.
//!
//! This module parses the SPIFFE id; the TLS plumbing stays with the
//! transport, so the resolver takes the chain and nothing else.
//!
//! # SPIFFE path shape
//!
//! The certificate's URI SAN must have the shape
//! `spiffe://<trust_domain>/<service>/<tenant_slug>`, as for the JWT-SVID
//! resolver; a deeper path (`spiffe://td/region/svc/tenant`) is refused.
//!
//! # TenantId source
//!
//! Unlike the JWT-SVID flow (where a custom `tid` claim carries the
//! typed [`TenantId`] UUID), an X509-SVID has no JWT claims. The
//! resolver takes a `slug → TenantId` lookup (typically a cached
//! `HashMap<String, TenantId>` populated at startup) and calls it on the
//! `tenant_slug` of the certificate it parses, so the tenant always follows
//! from the certificate. A slug the lookup does not know refuses the
//! request.
//!
//! The JWT-SVID resolver is `axess_factors::jwt::svid::JwtSvidResolver`
//! (`jwt-svid` feature).

use std::collections::BTreeMap;
use std::sync::Arc;

use axess_identity::{
    IdentityError, Issuer, Principal, PrincipalResolver, TenantId, TrustDomain, WorkloadId,
    WorkloadPrincipal,
};
use rustls_pki_types::CertificateDer;
use x509_parser::asn1_rs::{Any, Class, Header, Length, Oid, Tag, ToDer};
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::{
    OID_X509_EXT_BASIC_CONSTRAINTS, OID_X509_EXT_KEY_USAGE, OID_X509_EXT_SUBJECT_ALT_NAME,
};
use x509_parser::prelude::*;

/// Errors specific to the mTLS resolver layer.
///
/// Distinct from [`IdentityError`] so callers wiring the middleware can
/// log structured detail. The trait surface (`PrincipalResolver::resolve`)
/// still returns [`IdentityError`]; these are flattened to
/// [`IdentityError::NotAuthenticated`] or
/// [`IdentityError::InvalidSpiffeId`] before crossing the trait boundary,
/// mirroring the JWT-SVID resolver's user-enumeration discipline.
#[derive(Debug, thiserror::Error)]
pub enum MtlsError {
    /// The chain handed to [`MtlsResolver::from_chain`] was empty. The
    /// edge's readers treat an empty chain as none, so this is a
    /// defense-in-depth path.
    #[error("peer certificate chain is empty")]
    EmptyChain,
    /// The leaf certificate failed DER parsing.
    #[error("failed to parse peer certificate: {0}")]
    CertParse(String),
    /// The leaf certificate has no `Subject Alternative Name`
    /// extension. Not a SPIFFE X509-SVID.
    #[error("certificate has no Subject Alternative Name extension")]
    NoSan,
    /// The SAN had no `URI` entry starting with `spiffe://`.
    #[error("certificate SAN has no SPIFFE URI entry")]
    NoSpiffeUri,
    /// SPIFFE-ID validation failed (malformed URI, trust-domain
    /// mismatch, unexpected path shape).
    #[error(transparent)]
    Identity(#[from] IdentityError),
}

/// SPIFFE-ID components extracted from a peer certificate before
/// resolver construction. Returned by [`peek_spiffe`] so adopter
/// middleware can look up the typed [`TenantId`] from `tenant_slug`
/// (against its own registry) before building the resolver.
#[derive(Debug, Clone)]
pub struct SpiffeIdComponents {
    /// Parsed SPIFFE-ID: `spiffe://<trust_domain>/<service>/<tenant_slug>`.
    pub workload_id: WorkloadId,
    /// Trust domain from the SPIFFE-ID. Adopter middleware compares
    /// against the expected trust domain before constructing the
    /// resolver to fail fast on cross-domain certs.
    pub trust_domain: TrustDomain,
    /// Service name (second SPIFFE path segment).
    pub service_name: String,
    /// Tenant slug (third SPIFFE path segment). Adopter middleware
    /// uses this as the lookup key for the typed [`TenantId`].
    pub tenant_slug: String,
}

/// The tag of `uniformResourceIdentifier` among the names of a certificate
/// (RFC 5280, section 4.2.1.6).
const URI_NAME: Tag = Tag(6);

/// Extract and parse the SPIFFE-ID out of a peer certificate without
/// constructing a full [`MtlsResolver`]. Use this in adopter
/// middleware to drive the `tenant_slug → TenantId` lookup before
/// resolver construction.
///
/// Returns [`MtlsError::NoSan`] / [`MtlsError::NoSpiffeUri`] when the
/// cert is not a SPIFFE X509-SVID.
pub fn peek_spiffe(peer_cert: &CertificateDer<'_>) -> Result<SpiffeIdComponents, MtlsError> {
    let (_, cert) = X509Certificate::from_der(peer_cert.as_ref())
        .map_err(|e| MtlsError::CertParse(e.to_string()))?;

    let san_ext = cert
        .subject_alternative_name()
        .map_err(|e| MtlsError::CertParse(e.to_string()))?
        .ok_or(MtlsError::NoSan)?;

    // X509-SVID standard, sections 2 and 5.2: an SVID carries exactly one
    // URI SAN, the SPIFFE ID, and a validator rejects one with more, of
    // whatever scheme. Two names are ambiguous about who the peer is, and
    // "take the SPIFFE one" would let whoever controls the SAN order or a
    // second name pick the identity. A leaf is also never a CA: a
    // certificate that may sign other certificates (basicConstraints CA,
    // keyCertSign, cRLSign) is refused below.
    let mut uris = san_ext
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        });
    let spiffe_uri = uris.next().ok_or(MtlsError::NoSpiffeUri)?;
    if uris.next().is_some() {
        return Err(MtlsError::Identity(IdentityError::InvalidSpiffeId(
            "certificate carries more than one URI SAN".into(),
        )));
    }
    // The scheme of a SPIFFE ID is case-insensitive (SPIFFE-ID standard,
    // section 2.4); `WorkloadId::parse` keeps it in lower case.
    let scheme = spiffe_uri.get(..9);
    if !scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("spiffe://")) {
        return Err(MtlsError::NoSpiffeUri);
    }
    let names = cert
        .get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)
        .map_err(|e| MtlsError::CertParse(e.to_string()))?
        .ok_or(MtlsError::NoSan)?;
    refuse_other_spellings(names.value)?;
    reject_signing_leaf(&cert)?;

    let workload_id = WorkloadId::parse(spiffe_uri).map_err(MtlsError::Identity)?;
    let parts = workload_id.components().map_err(MtlsError::Identity)?;
    let (trust_domain, service_name, tenant_slug) = (
        parts.trust_domain,
        parts.service.to_owned(),
        parts.tenant_slug.to_owned(),
    );

    Ok(SpiffeIdComponents {
        workload_id,
        trust_domain,
        service_name,
        tenant_slug,
    })
}

/// Refuse the names of a certificate if a URI among them is spelled in
/// another way than DER spells it: as a constructed string, with a tag in the
/// long form, or with a length in more bytes than it needs. Refuse them too if
/// a URI among them is not ASCII, or if there are two. `names` is the value of
/// the subject alternative name extension, `GeneralNames`.
///
/// A certificate is DER (RFC 5280, section 4.1), and a checker that holds it
/// to that sees no URI in such a name, so the identity would be one the
/// checker never saw. The parser takes every spelling and does not tell them
/// apart, and it answers a URI that is not text as no URI at all, so a second
/// one written that way would go unseen. Public for the SPIRE client of
/// `axess-core`, which reads the same name; no part of the documented
/// interface.
#[doc(hidden)]
pub fn refuse_other_spellings(names: &[u8]) -> Result<(), MtlsError> {
    let unread = |e: &dyn std::fmt::Display| MtlsError::CertParse(e.to_string());
    let (_, names) = Any::from_der(names).map_err(|e| unread(&e))?;
    let mut rest = names.data;
    let mut uris = 0;
    while !rest.is_empty() {
        let (next, name) = Any::from_der(rest).map_err(|e| unread(&e))?;
        let length = Length::Definite(name.data.len());
        let header = Header::new(Class::ContextSpecific, false, URI_NAME, length);
        let header = header.to_der_vec().map_err(|e| unread(&e))?;
        if name.tag() == URI_NAME && !rest.starts_with(&header) {
            return Err(MtlsError::CertParse(
                "the URI name is not in the encoding of DER".to_owned(),
            ));
        }
        if name.tag() == URI_NAME {
            uris += 1;
            if !name.data.is_ascii() {
                return Err(MtlsError::CertParse("the URI name is not ASCII".to_owned()));
            }
        }
        rest = next;
    }
    if uris > 1 {
        return Err(MtlsError::CertParse(
            "the certificate has more than one URI name".to_owned(),
        ));
    }
    Ok(())
}

/// What `certificate` may sign, in the words of X.509, or `None` for a leaf
/// that may sign neither certificates nor revocation lists: what its basic
/// constraints (RFC 5280, section 4.2.1.9) and its key usage (section
/// 4.2.1.3) say.
///
/// Both are read here from their bytes, and a certificate in which either is
/// not in the encoding of DER is refused, as is one that holds an extension
/// whose identifier or whose frame is not. The parser answers basic
/// constraints it cannot read as none at all, and stops at the end of the
/// first value it finds, so an authority written another way would pass as a
/// leaf. Two forms outside DER are taken, since every reader takes them for
/// the same: `cA` and `critical` written out as `FALSE`.
///
/// Public for the SPIRE client of `axess-core`, which holds its peers to the
/// same rule; no part of the documented interface.
#[doc(hidden)]
pub fn signing_power(certificate: &X509Certificate<'_>) -> Result<Option<&'static str>, MtlsError> {
    let unread = |what: &str| MtlsError::CertParse(format!("{what} not in the encoding of DER"));
    let extensions = certificate.extensions();
    if !extensions.iter().all(|ext| is_der_oid(ext.oid.as_bytes())) {
        return Err(unread("the identifier of an extension is"));
    }
    if !extensions_in_der(certificate).ok_or_else(|| unread("the extensions are"))? {
        return Err(unread("an extension is"));
    }
    let value = |oid: &Oid<'_>| {
        certificate
            .get_extension_unique(oid)
            .map(|found| found.map(|ext| ext.value))
            .map_err(|e| MtlsError::CertParse(e.to_string()))
    };
    if let Some(basic) = value(&OID_X509_EXT_BASIC_CONSTRAINTS)?
        && is_authority(basic).ok_or_else(|| unread("the basic constraints are"))?
    {
        return Ok(Some("basicConstraints CA"));
    }
    if let Some(usage) = value(&OID_X509_EXT_KEY_USAGE)? {
        let first = first_usages(usage).ok_or_else(|| unread("the key usage is"))?;
        // Bits 5 and 6 of the named bits, counted from the first.
        if first & 0x04 != 0 {
            return Ok(Some("keyCertSign"));
        }
        if first & 0x02 != 0 {
            return Ok(Some("cRLSign"));
        }
    }
    Ok(None)
}

/// Whether no number in the identifier `oid` starts with a byte that adds
/// nothing, which DER does not write (X.690, section 8.19.2).
fn is_der_oid(oid: &[u8]) -> bool {
    oid.split_inclusive(|byte| byte & 0x80 == 0)
        .all(|number| number.first() != Some(&0x80))
}

/// Whether every extension of `certificate` is written as its identifier,
/// `critical` and one octet string, in the encoding of DER and with nothing
/// behind them; `None` when the certificate's fields cannot be read. The
/// parser stops behind the first octet string, so whatever follows it would
/// be seen by another reader and not by this one.
fn extensions_in_der(certificate: &X509Certificate<'_>) -> Option<bool> {
    let (_, signed) = Any::from_der(certificate.tbs_certificate.as_ref()).ok()?;
    let (mut fields, mut last) = (signed.data, None);
    while !fields.is_empty() {
        let (next, field) = Any::from_der(fields).ok()?;
        (fields, last) = (next, Some(field));
    }
    let Some(last) =
        last.filter(|field| field.header.is_contextspecific() && field.tag() == Tag(3))
    else {
        return Some(certificate.extensions().is_empty());
    };
    let mut rest = Any::from_der(last.data).ok()?.1.data;
    for extension in certificate.extensions() {
        let flags: &[&[u8]] = match extension.critical {
            true => &[&[0x01, 0x01, 0xFF]],
            false => &[&[], &[0x01, 0x01, 0x00]],
        };
        let identifier = in_der(Tag::Oid, extension.oid.as_bytes())?;
        let value = in_der(Tag::OctetString, extension.value)?;
        let mut behind = None;
        for flag in flags {
            let parts = [identifier.as_slice(), flag, &value].concat();
            behind = behind.or(rest.strip_prefix(in_der(Tag::Sequence, &parts)?.as_slice()));
        }
        let Some(next) = behind else {
            return Some(false);
        };
        rest = next;
    }
    Some(rest.is_empty())
}

/// `content` under `tag`, as DER writes it; `None` for a length no
/// certificate has.
fn in_der(tag: Tag, content: &[u8]) -> Option<Vec<u8>> {
    let length = Length::Definite(content.len());
    let header = Header::new(Class::Universal, tag == Tag::Sequence, tag, length);
    let mut written = header.to_der_vec().ok()?;
    written.extend_from_slice(content);
    Some(written)
}

/// The content of the one value `written` consists of, when that is `tag`
/// with a length of one byte.
fn only_value(written: &[u8], tag: u8) -> Option<&[u8]> {
    match written {
        [first, length, content @ ..]
            if *first == tag && *length < 0x80 && content.len() == usize::from(*length) =>
        {
            Some(content)
        }
        _ => None,
    }
}

/// Whether the basic constraints `written` name an authority; `None` when
/// they are not in the encoding of DER.
fn is_authority(written: &[u8]) -> Option<bool> {
    const CA: [u8; 3] = [0x01, 0x01, 0xFF];
    const NO_CA: [u8; 3] = [0x01, 0x01, 0x00];
    let fields = only_value(written, 0x30)?;
    let (authority, path_length) = if let Some(rest) = fields.strip_prefix(&CA) {
        (true, rest)
    } else {
        (false, fields.strip_prefix(&NO_CA).unwrap_or(fields))
    };
    let read = path_length.is_empty()
        || match only_value(path_length, 0x02)? {
            [first] => *first < 0x80,
            // A number is written in as few bytes as it needs.
            [0x00, second, ..] => *second >= 0x80,
            [first, ..] => *first < 0x80,
            [] => false,
        };
    read.then_some(authority)
}

/// The first eight usages of the key usage `written`, the first in the
/// highest bit; `None` when it is not in the encoding of DER.
fn first_usages(written: &[u8]) -> Option<u8> {
    match only_value(written, 0x03)? {
        [0] => Some(0),
        [unused @ 0..=7, usages @ ..] => {
            let last = usages.last()?;
            (last.trailing_zeros() >= u32::from(*unused)).then_some(usages[0])
        }
        _ => None,
    }
}

/// Refuse a certificate that is allowed to sign other certificates.
fn reject_signing_leaf(cert: &X509Certificate<'_>) -> Result<(), MtlsError> {
    match signing_power(cert)? {
        None => Ok(()),
        Some(what) => Err(MtlsError::Identity(IdentityError::InvalidSpiffeId(
            format!("X509-SVID leaf must not be a signing certificate ({what})"),
        ))),
    }
}

/// The adopter's registry: a tenant slug to its typed id, `None` when unknown.
type TenantLookup = Arc<dyn Fn(&str) -> Option<TenantId> + Send + Sync>;

/// Resolver that produces [`Principal::Workload`] from a SPIFFE
/// X509-SVID in a peer certificate.
///
/// Construction is per-request; the wrapped `peer_cert` is the leaf
/// from the rustls peer-cert chain.
pub struct MtlsResolver {
    expected_trust_domain: TrustDomain,
    peer_cert: CertificateDer<'static>,
    tenant_lookup: TenantLookup,
}

impl MtlsResolver {
    /// Construct a resolver. `expected_trust_domain` is the trust domain
    /// axess will accept; certs from any other trust domain are rejected on
    /// `resolve`. `tenant_lookup` maps the certificate's own `tenant_slug` to
    /// the typed [`TenantId`] (typically a cached
    /// `HashMap<String, TenantId>`); `resolve` calls it on the slug of the
    /// certificate it parsed and answers [`IdentityError::NotAuthenticated`]
    /// when it knows no such tenant.
    pub fn new(
        peer_cert: CertificateDer<'static>,
        expected_trust_domain: TrustDomain,
        tenant_lookup: impl Fn(&str) -> Option<TenantId> + Send + Sync + 'static,
    ) -> Self {
        Self {
            expected_trust_domain,
            peer_cert,
            tenant_lookup: Arc::new(tenant_lookup),
        }
    }

    /// Construct a resolver from the chain the client presented, taking
    /// its leaf: `MtlsResolver::from_chain(&certificates.chain(), ..)` over
    /// the `PeerCertificates` a handler read, or over the slice a
    /// certificate step receives. Returns [`MtlsError::EmptyChain`] when the
    /// chain holds no certificate.
    ///
    /// `tenant_lookup` is as for [`new`](Self::new).
    pub fn from_chain(
        chain: &[CertificateDer<'static>],
        expected_trust_domain: TrustDomain,
        tenant_lookup: impl Fn(&str) -> Option<TenantId> + Send + Sync + 'static,
    ) -> Result<Self, MtlsError> {
        let leaf = chain.first().ok_or(MtlsError::EmptyChain)?;
        Ok(Self::new(
            leaf.clone(),
            expected_trust_domain,
            tenant_lookup,
        ))
    }
}

impl PrincipalResolver for MtlsResolver {
    async fn resolve(&self) -> Result<Principal, IdentityError> {
        // Parse the cert here so the resolve path is the single source of
        // truth for the principal, tenant included.
        let comps = peek_spiffe(&self.peer_cert).map_err(|e| match e {
            MtlsError::Identity(id) => id,
            other => {
                tracing::debug!(error = %other, "MtlsResolver: peer cert rejected");
                IdentityError::NotAuthenticated
            }
        })?;

        if comps.trust_domain != self.expected_trust_domain {
            tracing::warn!(
                expected = %self.expected_trust_domain,
                presented = %comps.trust_domain,
                "MtlsResolver: trust domain mismatch",
            );
            return Err(IdentityError::InvalidSpiffeId(format!(
                "trust domain mismatch: expected {expected}, presented {presented}",
                expected = self.expected_trust_domain,
                presented = comps.trust_domain,
            )));
        }

        // The tenant is the registry's answer for the slug this certificate
        // names, not a value chosen before the certificate was read.
        let Some(tenant_id) = (self.tenant_lookup)(&comps.tenant_slug) else {
            tracing::warn!("MtlsResolver: tenant slug is not in the registry");
            return Err(IdentityError::NotAuthenticated);
        };

        Ok(Principal::Workload(WorkloadPrincipal {
            workload_id: comps.workload_id,
            trust_domain: comps.trust_domain,
            issuer: Issuer::Mtls,
            tenant_id,
            tenant_slug: comps.tenant_slug,
            service_name: comps.service_name,
            attributes: BTreeMap::new(),
        }))
    }
}

#[cfg(test)]
mod tests;
