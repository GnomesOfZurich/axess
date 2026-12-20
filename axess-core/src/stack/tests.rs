//! Unit tests of the stack's state and errors.

use super::*;

/// A level and an edge that are not `Clone` themselves: the state's
/// `Clone` is bounded on what it holds by value alone.
struct NotClone;

#[test]
fn a_stacked_state_clones_over_any_level_and_edge() {
    let state: Stacked<NotClone, u8, NotClone> = Stacked::new(7);
    let copy = state.clone();
    assert_eq!(*copy.app(), 7);
}

#[derive(Clone)]
struct AppState {
    name: &'static str,
}

impl FromRef<AppState> for &'static str {
    fn from_ref(state: &AppState) -> Self {
        state.name
    }
}

/// `App<T>` reads the application's state through `FromRef`.
#[tokio::test]
async fn app_reads_the_application_state_through_from_ref() {
    let state: Stacked<Sessionless, AppState> = Stacked::new(AppState { name: "acme" });
    let (mut parts, _) = axum::http::Request::new(()).into_parts();
    let App(name) = App::<&'static str>::from_request_parts(&mut parts, &state)
        .await
        .unwrap();
    assert_eq!(name, "acme");
}

/// The refusal names the setting to change.
#[test]
fn the_unix_edge_refusal_names_the_setting() {
    let text = StackError::UnixEdgeNeedsPrivateTransport.to_string();
    assert!(
        text.contains("TrustedProxies::private_transport()"),
        "{text}"
    );
}
