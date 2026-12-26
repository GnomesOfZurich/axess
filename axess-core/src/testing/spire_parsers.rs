//! The decoders of the SPIFFE Workload API's messages and the reader of the
//! gRPC frames around them, which read what the SPIRE agent sends and are
//! private to the crate, and the verifiers of a peer's certificate as one
//! question. The fuzz crate reaches them here. Nothing here is for an
//! application.

use serde_json::{Map, Value};

use crate::workload::spire::proto;
use crate::workload::spire::wire::FrameDecoder;

/// One `X509SVID`: its five fields as the agent sent them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct X509SvidFields {
    /// `spiffe_id`, field 1.
    pub spiffe_id: String,
    /// `x509_svid`, field 2.
    pub cert_chain: Vec<u8>,
    /// `x509_svid_key`, field 3.
    pub private_key: Vec<u8>,
    /// `bundle`, field 4.
    pub bundle: Vec<u8>,
    /// `hint`, field 5.
    pub hint: String,
}

/// One `X509SVIDResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct X509SvidAnswer {
    /// `svids`, field 1.
    pub svids: Vec<X509SvidFields>,
    /// `crl`, field 2.
    pub crls: Vec<Vec<u8>>,
    /// `federated_bundles`, field 3: each entry's key and value.
    pub federated_bundles: Vec<(String, Vec<u8>)>,
}

/// One `X509BundlesResponse`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct X509BundlesAnswer {
    /// `crl`, field 1.
    pub crls: Vec<Vec<u8>>,
    /// `bundles`, field 2: each entry's key and value.
    pub bundles: Vec<(String, Vec<u8>)>,
}

/// One `JWTSVID`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JwtSvidFields {
    /// `spiffe_id`, field 1.
    pub spiffe_id: String,
    /// `svid`, field 2.
    pub token: String,
    /// `hint`, field 3.
    pub hint: String,
}

/// What an `X509SVIDResponse` holds; `None` when it is refused.
pub fn read_x509_svids(message: &[u8]) -> Option<X509SvidAnswer> {
    let read = proto::decode_x509_svid_response(message).ok()?;
    let svids = read.svids.into_iter().map(|svid| X509SvidFields {
        spiffe_id: svid.spiffe_id,
        cert_chain: svid.cert_chain,
        private_key: svid.private_key.to_vec(),
        bundle: svid.bundle,
        hint: svid.hint,
    });
    Some(X509SvidAnswer {
        svids: svids.collect(),
        crls: read.crls,
        federated_bundles: read.federated_bundles,
    })
}

/// What an `X509BundlesResponse` holds; `None` when it is refused.
pub fn read_x509_bundles(message: &[u8]) -> Option<X509BundlesAnswer> {
    let read = proto::decode_x509_bundles_response(message).ok()?;
    Some(X509BundlesAnswer {
        crls: read.crls,
        bundles: read.bundles,
    })
}

/// The bundles of a `JWTBundlesResponse`; `None` when it is refused.
pub fn read_jwt_bundles(message: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    Some(proto::decode_jwt_bundles_response(message).ok()?.bundles)
}

/// The tokens of a `JWTSVIDResponse`; `None` when it is refused.
pub fn read_jwt_svids(message: &[u8]) -> Option<Vec<JwtSvidFields>> {
    let read = proto::decode_jwt_svid_response(message).ok()?;
    let svids = read.into_iter().map(|svid| JwtSvidFields {
        spiffe_id: svid.spiffe_id,
        token: svid.token.to_string(),
        hint: svid.hint,
    });
    Some(svids.collect())
}

/// The identity and the claims of a `ValidateJWTSVIDResponse`; `None` when
/// it is refused.
pub fn read_validated_jwt_svid(message: &[u8]) -> Option<(String, Map<String, Value>)> {
    let read = proto::decode_validate_jwt_svid_response(message).ok()?;
    Some((read.spiffe_id, read.claims))
}

/// Where the reading of a stream of frames stood at its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramesEnd {
    /// After a whole frame, or before the first.
    Whole,
    /// Inside a frame.
    Partial,
    /// At a frame that is refused; nothing after it is read.
    Refused,
}

/// The messages of the gRPC frames in `chunks`, read as the client reads
/// them: each chunk as it arrives, and every whole message after it, none
/// longer than `max_message_bytes`.
pub fn read_frames<'a>(
    chunks: impl IntoIterator<Item = &'a [u8]>,
    max_message_bytes: usize,
) -> (Vec<Vec<u8>>, FramesEnd) {
    let mut decoder = FrameDecoder::new(max_message_bytes);
    let mut messages = Vec::new();
    for chunk in chunks {
        decoder.push(chunk);
        loop {
            match decoder.next_message() {
                Ok(Some(message)) => messages.push(message.to_vec()),
                Ok(None) => break,
                Err(_) => return (messages, FramesEnd::Refused),
            }
        }
    }
    let end = if decoder.is_empty() {
        FramesEnd::Whole
    } else {
        FramesEnd::Partial
    };
    (messages, end)
}

/// The verifiers of a peer's certificate.
#[cfg(feature = "outbound-mtls")]
pub use peer::peer_admitted;

#[cfg(feature = "outbound-mtls")]
mod peer {
    use std::sync::Arc;
    use std::time::Duration;

    use axess_clock::Timestamp;
    use axess_identity::WorkloadId;
    use rustls::client::danger::ServerCertVerifier;
    use rustls::server::danger::ClientCertVerifier;
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

    use crate::workload::spire::{
        SpiffeClientCertVerifier, SpiffeServerCertVerifier, X509Bundle, X509BundleSet,
    };

    /// Whether a peer that presents `leaf` at `now` is admitted as `peer`, whose
    /// trust domain has the one authority `authority`: as a server, and as a
    /// client.
    ///
    /// # Panics
    ///
    /// When `authority` is no certificate, or `now` is before 1970.
    pub fn peer_admitted(
        authority: &[u8],
        peer: &WorkloadId,
        leaf: &[u8],
        now: Timestamp,
    ) -> (bool, bool) {
        let domain = peer.trust_domain();
        let authorities = vec![CertificateDer::from(authority.to_vec())];
        let bundle = X509Bundle::new(domain.clone(), authorities).expect("an authority");
        let bundles = Arc::new(Arc::new(X509BundleSet::new([bundle])));
        let provider = crate::tls::default_provider();
        let own = [domain];
        let servers = SpiffeServerCertVerifier::new(bundles.clone(), provider.clone(), own.clone())
            .with_peer_ids([peer.clone()]);
        let clients =
            SpiffeClientCertVerifier::new(bundles, provider, own).with_peer_ids([peer.clone()]);
        let leaf = CertificateDer::from(leaf);
        let seconds = u64::try_from(now.unix_seconds()).expect("a time after 1970");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(seconds));
        let name = ServerName::try_from("workload.invalid").expect("a name");
        (
            servers
                .verify_server_cert(&leaf, &[], &name, &[], now)
                .is_ok(),
            clients.verify_client_cert(&leaf, &[], now).is_ok(),
        )
    }
}
