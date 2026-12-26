//! The placeholder check `route_gate!` makes in a `const` and
//! `route_gated` makes again where the router is built.

use super::*;

#[test]
fn a_placeholder_the_path_names_passes() {
    for (path, template) in [
        ("/doc/{id}", "Document:{id}"),
        ("/doc/{id}/reviewers", "Document:{id}"),
        ("/t/{tenant}/doc/{doc_id}", "Sub::Document:{doc_id}"),
        ("/files/{*path}", "File:{path}"),
        ("/doc/{id}", "Platform:tenant"),
        ("/settings", "Platform:tenant"),
        ("/files/{{id}}/{id}", "File:{id}"),
        ("/files/{{{{x}}}}/{id}", "File:{id}"),
        ("/files/{{x/{id}", "File:{id}"),
        ("/files/{{x}}{id}", "File:{id}"),
        ("/docs/{a}}b}/{id}", "Doc:{id}"),
    ] {
        assert_eq!(placeholder_fault(path, template), None, "{path} {template}");
    }
    const _: () = assert_placeholders_in_path("/doc/{id}", "Document:{id}");
}

/// A path that does not hold the placeholder as a whole parameter is
/// refused. A doubled brace is a literal one, as the router reads it, so
/// `/files/{{id}}` routes the text `/files/{id}` and has no parameter; a
/// name the router reads as `id}` or `x{id` is not `id` either.
#[test]
fn a_placeholder_the_path_does_not_name_is_refused() {
    for (path, template) in [
        ("/docs/{doc}", "Doc:{id}"),
        ("/docs", "Doc:{id}"),
        ("/docs/{idx}", "Doc:{id}"),
        ("/docs/{i}", "Doc:{id}"),
        ("/docs/{ix}", "Doc:{id}"),
        ("/docs/{}", "Doc:{id}"),
        ("/docs/{doc}", "{id}"),
        ("/docs/id", "Doc:{id}"),
        ("/docs/{id", "Doc:{id}"),
        ("/docs/{*idx}", "Doc:{id}"),
        ("/files/{{id}}", "File:{id}"),
        ("/files/{{*id}}", "File:{id}"),
        ("/docs/{{{id}}}", "Doc:{id}"),
        ("/docs/{x{id}", "Doc:{id}"),
    ] {
        let fault =
            placeholder_fault(path, template).unwrap_or_else(|| panic!("{path} {template} passed"));
        assert!(
            fault.contains("not a parameter of the route's path"),
            "{fault}"
        );
    }
}

/// `route_gate!` runs this check beside the template's own, in a `const` of
/// its own, so it answers for a template that check refuses too.
#[test]
fn a_template_whose_brace_is_never_closed_has_no_placeholder() {
    assert_eq!(placeholder_fault("/docs", "Doc:{id"), None);
}

/// The check `route_gate!` makes in a `const` panics, which is the compile
/// error there.
#[test]
#[should_panic(expected = "not a parameter of the route's path")]
fn the_check_of_a_path_without_the_placeholder_panics() {
    assert_placeholders_in_path("/docs/{doc}", "Doc:{id}");
}

/// An arm with no authorization gate is routed as it is, and arms of
/// different methods are merged onto the one path.
#[tokio::test]
async fn ungated_arms_are_merged_onto_the_path() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let router: Router = route_gated(
        Router::new(),
        "/x",
        [
            GatedArm::ungated(axum::routing::get(|| async { "get" })),
            GatedArm::ungated(axum::routing::post(|| async { "post" })),
        ],
    );
    for (method, status) in [
        ("GET", StatusCode::OK),
        ("POST", StatusCode::OK),
        ("PUT", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let request = Request::builder()
            .method(method)
            .uri("/x")
            .body(Body::empty())
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), status, "{method}");
    }
}
