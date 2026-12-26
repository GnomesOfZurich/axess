//! A client built on the blocking pool of a runtime that shuts down.

use super::*;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime")
}

/// A build the runtime cancels says so: it is no fault of the TLS
/// configuration, which an operator would otherwise go and look at.
#[test]
fn a_build_cut_by_the_end_of_the_runtime_is_no_tls_error() {
    let ended = runtime();
    let handle = ended.handle().clone();
    ended.shutdown_background();

    let policy = EgressPolicy::screened();
    let mut build = std::pin::pin!(policy.build_credential_client_on_pool(|settings| settings));
    let polled_within = std::future::poll_fn(|cx| {
        let within = handle.enter();
        let polled = build.as_mut().poll(cx);
        drop(within);
        polled
    });
    let answer = runtime().block_on(polled_within);
    assert!(
        matches!(answer, Err(ClientBuildError::RuntimeEnded)),
        "{answer:?}"
    );
}
