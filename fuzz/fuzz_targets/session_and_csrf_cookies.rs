// Fuzz the two signed values a browser carries: the session cookie and the
// CSRF token, end to end through the stack.
//
// Invariant: the cookies of a signed-in browser are its session, and its
// form with its token is taken. The session cookie as arbitrary text, or
// with one byte changed, taken away or added, is nobody's session. The token
// with such a change is refused in the header, in the header and the cookie
// at once (what somebody who can plant a cookie sends), and beside the
// session of another browser, and a refused request never reaches the
// handler. A form that carries the token as a field is taken when that is
// the first field of its name, whatever stands around it, and its handler
// reads the body as it was sent, byte for byte.
//
// The input's first three bytes choose the change; the rest is the text.
#![no_main]

use std::sync::LazyLock;

use axess_clock::{Clock as _, SystemClock};
use axess_core::authn::{TenantId, UserId};
use axess_core::middleware::csrf::{CsrfFormToken, DEFAULT_CSRF_FORM_FIELD as FORM_FIELD};
use axess_core::session::store::{
    Admission, MemorySessionStore, RegisterOutcome, SessionRegistry as _,
};
use axess_core::session::{MemorySessionRegistry, Sessions, UnrecordedSessionEnds};
use axess_core::testing::fixtures::serve_guarded;
use axess_core::testing::{AuthSessionTestExt, TEST_SESSION_KEY_SEED, test_csrf, test_signing_key};
use axess_core::{AuthSession, SystemRng};
use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::routing::get;
use libfuzzer_sys::fuzz_target;
use tower::ServiceExt as _;

/// The status the page answers a signed-in browser with, and the one it
/// answers anyone else.
const SIGNED_IN: StatusCode = StatusCode::OK;
const GUEST: StatusCode = StatusCode::NO_CONTENT;

/// One signed-in browser: its session cookie, and its CSRF token with the
/// name of the cookie that carries it.
struct Browser {
    session: String,
    csrf: (String, String),
}

struct Fixture {
    rt: tokio::runtime::Runtime,
    app: Router,
    browser: Browser,
    other: Browser,
}

impl Fixture {
    /// The answer to a request with these cookies and, for a form, this
    /// token; `None` when a header cannot hold them.
    fn ask(&self, form: bool, cookies: &str, token: Option<&str>) -> Option<StatusCode> {
        let mut request = if form {
            Request::post("/page")
        } else {
            Request::get("/page")
        };
        request = request.header(header::COOKIE, HeaderValue::from_str(cookies).ok()?);
        if let Some(token) = token {
            request = request.header("x-csrf-token", HeaderValue::from_str(token).ok()?);
        }
        let request = request.body(Body::empty()).ok()?;
        let answer = self.rt.block_on(self.app.clone().oneshot(request));
        Some(answer.expect("infallible").status())
    }
}

/// A form of `fields` and, last, the browser's token.
fn posted_form(fixture: &Fixture, fields: &[u8]) {
    let (name, token) = &fixture.browser.csrf;
    let form = [fields, format!("&{FORM_FIELD}={token}").as_bytes()].concat();
    let first = url::form_urlencoded::parse(fields)
        .find(|(field, _)| field == FORM_FIELD)
        .map(|(_, value)| value.into_owned());
    let request = Request::post("/page")
        .header(
            header::COOKIE,
            format!("{}; {name}={token}", fixture.browser.session),
        )
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form.clone()))
        .expect("a valid request");
    let (status, body) = fixture.rt.block_on(async {
        let answer = fixture.app.clone().oneshot(request).await;
        let answer = answer.expect("infallible");
        let status = answer.status();
        let body = to_bytes(answer.into_body(), usize::MAX).await;
        (status, body.expect("the body is in memory"))
    });
    if first.is_none_or(|first| first == *token) {
        assert_eq!(status, StatusCode::CREATED, "{form:02x?}");
        assert_eq!(body, form);
    } else {
        assert_eq!(status, StatusCode::FORBIDDEN, "{form:02x?}");
    }
}

/// Signs a browser in and reads the cookies it is sent.
async fn sign_in(app: &Router) -> Browser {
    let request = Request::get("/login")
        .body(Body::empty())
        .expect("a valid request");
    let answer = app.clone().oneshot(request).await.expect("infallible");
    assert_eq!(answer.status(), SIGNED_IN);
    let cookies: Vec<(String, String)> = answer
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|cookie| {
            let pair = cookie.to_str().expect("a cookie is text");
            let pair = pair.split(';').next().unwrap_or_default();
            let (name, value) = pair.split_once('=').expect("a cookie has a value");
            (name.to_owned(), value.to_owned())
        })
        .collect();
    let named = |end: &str| {
        let cookie = cookies.iter().find(|(name, _)| name.ends_with(end));
        let names = || cookies.iter().map(|(name, _)| name).collect::<Vec<_>>();
        cookie
            .cloned()
            .unwrap_or_else(|| panic!("a sign-in sets {end}, not {:?}", names()))
    };
    let (name, value) = named("axess.sid");
    Browser {
        session: format!("{name}={value}"),
        csrf: named("axess.csrf"),
    }
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    let registry = MemorySessionRegistry::new();
    let entries = registry.clone();
    let login = |session: AuthSession, token: CsrfFormToken| async move {
        let user = UserId::new(&SystemRng);
        let tenant = TenantId::new(&SystemRng);
        session
            .set_authenticated(user, tenant, SystemClock.now())
            .await;
        // As the authentication service does: a signed-in session the
        // registry does not hold is ended and gets no cookie.
        let key = session.session_key().await;
        let registered = entries.register(&user, &key, Admission::immediate()).await;
        assert_eq!(registered, Ok(RegisterOutcome::Registered));
        drop(token.into_string());
        SIGNED_IN
    };
    let routes = Router::new().route("/login", get(login)).route(
        "/page",
        get(|session: AuthSession| async move {
            if session.is_authenticated().await {
                SIGNED_IN
            } else {
                GUEST
            }
        })
        // What the handler was sent, back again.
        .post(|body: Bytes| async move { (StatusCode::CREATED, body) }),
    );
    let sessions = Sessions::new(
        MemorySessionStore::new(),
        test_signing_key(TEST_SESSION_KEY_SEED),
        registry.handle(),
        UnrecordedSessionEnds::insecure(),
    );
    let app = serve_guarded(routes, test_csrf(), sessions);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let (browser, other) = rt.block_on(async { (sign_in(&app).await, sign_in(&app).await) });
    Fixture {
        rt,
        app,
        browser,
        other,
    }
});

/// `value` with one byte changed, taken away or added.
fn changed(value: &str, how: u8, at: u8, by: u8) -> String {
    let at = usize::from(at) * value.len() / 256;
    let c = char::from(b' ' + by % 95);
    let mut changed = value.to_owned();
    match how % 3 {
        0 => changed.replace_range(at..=at, &c.to_string()),
        1 => changed.insert(at, c),
        _ => {
            changed.remove(at);
        }
    }
    changed
}

/// Whether the cookie reader hands `value` on as it is: a `;` ends it and
/// the spaces around it are dropped.
fn read_as(value: &str) -> &str {
    value.split(';').next().unwrap_or_default().trim()
}

fuzz_target!(|data: &[u8]| {
    let Some((&[how, at, by], text)) = data.split_first_chunk::<3>() else {
        return;
    };
    let fixture = &*FIXTURE;
    let browser = &fixture.browser;
    let (csrf_name, token) = &browser.csrf;
    let (session_name, session) = browser.session.split_once('=').expect("it has a value");

    assert_eq!(fixture.ask(false, &browser.session, None), Some(SIGNED_IN));
    let both = format!("{}; {csrf_name}={token}", browser.session);
    let posted = fixture.ask(true, &both, Some(token));
    assert_eq!(posted, Some(StatusCode::CREATED));

    let mut sessions = vec![changed(session, how, at, by)];
    let mut tokens = vec![changed(token, how, at, by), fixture.other.csrf.1.clone()];
    if let Ok(text) = std::str::from_utf8(text) {
        sessions.push(text.to_owned());
        tokens.push(text.to_owned());
    }
    for value in sessions {
        if read_as(&value) == session {
            continue;
        }
        let answer = fixture.ask(false, &format!("{session_name}={value}"), None);
        assert!(
            matches!(answer, None | Some(GUEST)),
            "{value:?}: {answer:?}"
        );
    }
    for value in tokens {
        if read_as(&value) == token || value.trim() == token {
            continue;
        }
        for cookies in [
            both.clone(),
            format!("{}; {csrf_name}={value}", browser.session),
        ] {
            let answer = fixture.ask(true, &cookies, Some(&value));
            assert!(
                matches!(answer, None | Some(StatusCode::FORBIDDEN)),
                "{value:?}: {answer:?}"
            );
        }
    }
    assert_eq!(fixture.ask(true, &both, None), Some(StatusCode::FORBIDDEN));
    posted_form(fixture, text);
});
