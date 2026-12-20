//! Unit tests of the certificate slot and its defensive reader.

use super::*;
use crate::stack::{Certificates, Edge, Sessionless, Stacked};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

type WithCertificates = Stacked<Sessionless, (), Edge<SocketAddr, (), (), Certificates>>;

fn chain(len: usize) -> Chain {
    (0..len)
        .map(|i| CertificateDer::from(vec![u8::try_from(i).unwrap_or(0)]))
        .collect::<Vec<_>>()
        .into()
}

/// The slot calls its source once per request, keeps the answer for later
/// readers, and treats an empty chain as none.
#[test]
fn the_slot_keeps_its_first_answer_and_an_empty_chain_is_none() {
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let slot: CertificateSlot<SocketAddr> = CertificateSlot::new(Arc::new(move |_, _| {
        counted.fetch_add(1, Ordering::SeqCst);
        Some(chain(2))
    }));
    let peer: SocketAddr = "203.0.113.9:1".parse().unwrap();
    let headers = HeaderMap::new();
    assert_eq!(slot.chain(&headers, &peer).map(|c| c.len()), Some(2));
    assert_eq!(slot.chain(&headers, &peer).map(|c| c.len()), Some(2));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let empty: CertificateSlot<SocketAddr> = CertificateSlot::new(Arc::new(|_, _| Some(chain(0))));
    assert!(empty.chain(&headers, &peer).is_none());
}

/// The defensive branch: a reader under an edge with a certificate source,
/// on a request that carries no slot, answers 500 with one error.
#[tokio::test]
async fn a_reader_without_the_slot_is_a_server_error() {
    use axess_testing::mock_tracing::TracingCapture;
    let capture = TracingCapture::install();
    let (mut parts, _) = axum::http::Request::new(()).into_parts();
    let state: WithCertificates = Stacked::new(());
    let refused = <PeerCertificates as FromRequestParts<_>>::from_request_parts(&mut parts, &state)
        .await
        .err();
    assert_eq!(refused, Some(StatusCode::INTERNAL_SERVER_ERROR));
    let errors: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].message.contains("slot"), "{}", errors[0]);
}
