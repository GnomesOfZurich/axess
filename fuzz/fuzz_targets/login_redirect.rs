// Fuzz the redirect to the login page, `AuthGate::redirect_to`, end to end:
// it writes the address a stranger asked for into the address the browser is
// sent to.
//
// Invariant: whatever was asked for, the browser is sent to the login page
// the application named, on its host and under its path, with the login
// page's own parameters as they were and one more. A browser that follows
// that one, or its path alone, stays on the application's host and comes to
// the address that was asked for, the slashes it begins with being one. The
// value is the address character for character, unless dot segments hid a
// second slash at its start.
//
// The input is the path and query of the request.
#![no_main]

use std::sync::LazyLock;

use axess_core::principal::SessionPrincipals;
use axess_core::session::store::MemorySessionStore;
use axess_core::stack::prelude::*;
use axess_core::stack::{AuthGate, AuthStack, SessionOnly, Stacked};
use axess_core::testing::{test_edge, test_sessions};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, Uri, header};
use axum::routing::get;
use libfuzzer_sys::fuzz_target;
use tower::ServiceExt as _;
use url::Url;

const HERE: &str = "https://app.example";

/// The login pages: one of the application's own, one with parameters, one
/// of which ends like the added one's name, and one on another host.
const LOGIN_PAGES: [&str; 3] = [
    "/login",
    "/login?lang=sv&mynext=%26a",
    "https://id.example:8443/sign/in?client=a%20b",
];

struct Fixture {
    rt: tokio::runtime::Runtime,
    apps: Vec<(Url, Router)>,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let base = Url::parse(HERE).expect("a valid URL");
    let app = |page: &'static str| {
        let gate = || AuthGate::authenticated().redirect_to(page, "next");
        let routes: Router<Stacked<SessionOnly>> = Router::new()
            .route("/", get(|| async { "in" }).gate(gate()))
            .route("/{*rest}", get(|| async { "in" }).gate(gate()));
        let stack = AuthStack::new((), test_edge());
        let routes = stack
            .session_without_csrf(routes)
            .sessions(
                test_sessions(MemorySessionStore::new()),
                SessionPrincipals::session(),
            )
            .expect("the fixture's session settings stand");
        let app = stack
            .edge(routes)
            .serve()
            .into_test_router(([127, 0, 0, 1], 40_000).into());
        (base.join(page).expect("a valid login page"), app)
    };
    Fixture {
        rt: tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime"),
        apps: LOGIN_PAGES.into_iter().map(app).collect(),
    }
});

fuzz_target!(|data: &[u8]| {
    let mut target = b"/".to_vec();
    target.extend_from_slice(data);
    let Ok(asked) = Uri::try_from(target) else {
        return;
    };
    // A target that starts with two slashes parses as a path, not as a host.
    assert_eq!(asked.authority(), None);
    let base = Url::parse(HERE).expect("a valid URL");
    let one_slash = |text: &str| format!("/{}", text.trim_start_matches(['/', '\\']));
    let plain = one_slash(&asked.to_string());
    let wanted = base.join(&plain).expect("an address on this host");
    for (page, app) in &FIXTURE.apps {
        let request = Request::get(asked.clone())
            .body(Body::empty())
            .expect("a valid request");
        let answer = FIXTURE
            .rt
            .block_on(app.clone().oneshot(request))
            .expect("infallible");
        if answer.status() == StatusCode::NOT_FOUND {
            continue;
        }
        assert!(answer.status().is_redirection(), "{asked}: {answer:?}");
        let location = answer.headers()[header::LOCATION]
            .to_str()
            .expect("a location is text");
        let sent = base.join(location).expect("a location is a URL");
        assert_eq!(sent.origin(), page.origin(), "{location}");
        assert_eq!(sent.path(), page.path(), "{location}");
        assert_eq!(sent.fragment(), None, "{location}");
        let mut kept: Vec<(String, String)> = page.query_pairs().into_owned().collect();
        let (mut added, mut pairs): (Vec<_>, Vec<_>) = sent
            .query_pairs()
            .into_owned()
            .partition(|(name, _)| name == "next");
        kept.sort_unstable();
        pairs.sort_unstable();
        assert_eq!(pairs, kept, "{location}");
        let (_, next) = added.pop().expect("the address asked for");
        assert_eq!(added, [], "{location}");

        let followed = base.join(&next).expect("a reference");
        assert_eq!(followed.origin(), base.origin(), "{location}");
        assert!(!followed.path().starts_with("//"), "{location}");
        assert_eq!(followed.path(), one_slash(wanted.path()), "{location}");
        assert_eq!(followed.query(), wanted.query(), "{location}");
        if !wanted.path().starts_with("//") {
            assert_eq!(next, plain, "{location}");
        }
    }
});
