//! Unit tests of the address layer: what it leaves for the readers, and
//! its defensive answer to a request with no connect info.

use super::*;
use axum::body::Body;
use axum::extract::ConnectInfo;
use std::net::SocketAddr;
use tower::ServiceExt;

/// The inner service of these tests: it answers with the address the layer
/// left on the request, or "none".
fn echo() -> impl Service<Request, Response = Response, Error = Infallible, Future: Send>
+ Clone
+ Send
+ Sync
+ 'static {
    tower::service_fn(|request: Request| async move {
        let seen = Resolved::of(request.extensions())
            .map_or_else(|| "none".to_owned(), |r| format!("{} {}", r.ip, r.source));
        Ok::<_, Infallible>(seen.into_response())
    })
}

fn layer(proxies: TrustedProxies) -> AddressLayer<SocketAddr> {
    AddressLayer::new(
        AddressSource::Proxies {
            proxies,
            peer_ip: |peer: &SocketAddr| Some(peer.ip()),
        },
        crate::client_address::Ipv6Grouping::default(),
        #[cfg(feature = "mtls")]
        None,
    )
}

async fn body(response: Response) -> String {
    use http_body_util::BodyExt;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// A request with its connect info reaches the inner service carrying the
/// address the walk found.
#[tokio::test]
async fn a_resolved_request_carries_its_address_inward() {
    let service = layer(TrustedProxies::default()).layer(echo());
    let mut request = Request::new(Body::empty());
    request
        .extensions_mut()
        .insert(ConnectInfo("203.0.113.9:1".parse::<SocketAddr>().unwrap()));
    let response = service.oneshot(request).await.unwrap();
    assert_eq!(body(response).await, "203.0.113.9 peer");
}

/// The defensive branch: a request that reaches the edge with no connect
/// info, which a served stack never hands it, is answered 500 with one
/// error, and the inner service is not called.
#[tokio::test]
async fn a_request_without_connect_info_is_a_server_error() {
    use axess_testing::mock_tracing::TracingCapture;
    let capture = TracingCapture::install();
    let service = layer(TrustedProxies::default()).layer(echo());
    let response = service.oneshot(Request::new(Body::empty())).await.unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_ne!(
        body(response).await,
        "none",
        "the inner service did not run"
    );
    let errors: Vec<_> = capture
        .events()
        .into_iter()
        .filter(|e| e.level == tracing::Level::ERROR)
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].message.contains("connect info"), "{}", errors[0]);
}
