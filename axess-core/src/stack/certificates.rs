//! The client certificate chain: the slot the address layer writes on an
//! edge with a certificate source, and its reader.
//!
//! The address layer reads no certificate. It leaves a slot holding the
//! edge's source and an empty cell, and the first reader of a request calls
//! the source and keeps what it found there; a later reader in the same
//! request (a gate, then the handler) takes the kept chain. So a request
//! that reads no chain never calls the source.

use std::cell::Cell;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

use axum::extract::{ConnectInfo, FromRequestParts, OptionalFromRequestParts};
use axum::http::{HeaderMap, StatusCode, request::Parts};
use rustls_pki_types::CertificateDer;

use super::{EdgeProfile, HasCertificates, Peer, StackState};

/// A chain, leaf first.
pub type Chain = Arc<[CertificateDer<'static>]>;

/// An edge's certificate source: the peer type's own chain, or the
/// adopter's parse of the terminator's header.
pub type CertificateSource<P> = Arc<dyn Fn(&HeaderMap, &P) -> Option<Chain> + Send + Sync>;

/// The per-request slot: the edge's source, and the chain its first reader
/// found.
pub struct CertificateSlot<P> {
    source: CertificateSource<P>,
    kept: OnceLock<Option<Chain>>,
}

impl<P> Clone for CertificateSlot<P> {
    fn clone(&self) -> Self {
        Self {
            source: self.source.clone(),
            kept: self.kept.clone(),
        }
    }
}

impl<P> CertificateSlot<P> {
    pub(super) fn new(source: CertificateSource<P>) -> Self {
        Self {
            source,
            kept: OnceLock::new(),
        }
    }

    /// The request's chain: the kept one, or the source's answer for these
    /// headers and this peer, kept. An empty chain is none.
    fn chain(&self, headers: &HeaderMap, peer: &P) -> Option<Chain> {
        self.kept
            .get_or_init(|| (self.source)(headers, peer).filter(|chain| !chain.is_empty()))
            .clone()
    }
}

/// The target of the readers' log lines.
const TARGET: &str = "axess::certificates";

/// The chain of the request whose parts these are: `Ok(None)` when it
/// presented none, `Err` (logged) when the slot or the connect info is
/// missing, which a served request always has.
pub(crate) fn read<P: Peer>(parts: &Parts) -> Result<Option<Chain>, StatusCode> {
    let Some(slot) = parts.extensions.get::<CertificateSlot<P>>() else {
        tracing::error!(
            target: TARGET,
            "a request reached a certificate reader without the slot the edge writes; it was not \
             served through an edge with a certificate source, or a layer rebuilt it without its \
             extensions; answering 500"
        );
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Some(ConnectInfo(peer)) = parts.extensions.get::<ConnectInfo<P>>() else {
        tracing::error!(
            target: TARGET,
            "a request reached a certificate reader without its connect info; answering 500"
        );
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    Ok(slot.chain(&parts.headers, peer))
}

/// The client certificate chain the request presented, from the edge's
/// certificate source (feature `mtls`).
///
/// An extractor under an edge with
/// [`peer_certificates`](super::Edge::peer_certificates) or
/// [`supplied_certificates`](super::Edge::supplied_certificates), and under
/// no other: a request that presented no chain (or an empty one) is
/// answered 401, and `Option<PeerCertificates>` reads `None` for it. It is
/// not a value of the request's extensions (it is not `Sync`), so a read
/// of it there does not compile. Hold it by value, across an `.await`
/// included: [`chain`](Self::chain) hands out the chain's `Arc`.
#[derive(Debug, Clone)]
pub struct PeerCertificates {
    chain: Chain,
    not_sync: PhantomData<Cell<()>>,
}

impl PeerCertificates {
    /// The chain, leaf first. `MtlsResolver::from_chain` takes it as a
    /// slice: `&certificates.chain()`.
    pub fn chain(&self) -> Chain {
        self.chain.clone()
    }
}

impl<S> FromRequestParts<S> for PeerCertificates
where
    S: StackState,
    S::Edge: HasCertificates,
{
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        match read::<<S::Edge as EdgeProfile>::Peer>(parts)? {
            Some(chain) => Ok(Self {
                chain,
                not_sync: PhantomData,
            }),
            None => Err(StatusCode::UNAUTHORIZED),
        }
    }
}

impl<S> OptionalFromRequestParts<S> for PeerCertificates
where
    S: StackState,
    S::Edge: HasCertificates,
{
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Option<Self>, Self::Rejection> {
        Ok(
            read::<<S::Edge as EdgeProfile>::Peer>(parts)?.map(|chain| Self {
                chain,
                not_sync: PhantomData,
            }),
        )
    }
}

#[cfg(test)]
mod tests;
