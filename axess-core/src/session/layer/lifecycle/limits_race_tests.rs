//! What the limits of a session's stored data do when two requests write it at
//! once, and when the cap was lowered under stored sessions.

use crate::MemorySessionStore;
use crate::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, LdapBindFactorConfig, ZeroizedString,
};
use crate::authn::service::{AuthnService, RequestAuthnService};
use crate::authn::store::AuthMethod;
use crate::authn::{AuditContext, RequestAudit};
use crate::session::data::{CustomLimits, LIBRARY_ROW_BYTES};
use crate::session::store::SessionStore;
use crate::session::{AuthSession, Sessions, SigningKey, UnrecordedSessionEnds};
use crate::testing::fixtures::*;
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_factors::ldap::{LdapBindResult, LdapError, LdapProvider};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::get;
use serde_json::json;
use std::sync::Arc;
use std::{future::Future, pin::Pin};
use tower::ServiceExt as _;

async fn ask(app: &Router, path: &str, cookie: Option<&str>) -> (StatusCode, String, String) {
    let mut request = Request::get(path);
    if let Some(cookie) = cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let set = response
        .headers()
        .get(header::SET_COOKIE)
        .map_or("", |s| s.to_str().unwrap());
    let set = set.split(';').next().unwrap_or_default().to_owned();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, set, String::from_utf8(body.to_vec()).unwrap())
}

fn key() -> SigningKey {
    SigningKey::try_from(crate::testing::test_key(13)).unwrap()
}

/// `/begin` stores a small cart, `/ticket` a ticket, `/fill` a cart of as many
/// bytes as the `x-n` header says, and `/who` says who is signed in and how
/// large the cart is.
fn plain<S>(sessions: Sessions<S>) -> Router
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    serve_session_only(
        Router::new()
            .route("/begin", get(|s: AuthSession| async move { s.set_custom("cart", json!("c")).await.to_string() }))
            .route("/ticket", get(|s: AuthSession| async move { s.set_custom("ticket", json!(1)).await.to_string() }))
            .route("/fill", get(|s: AuthSession, h: HeaderMap| async move {
                let n: usize = h["x-n"].to_str().unwrap().parse().unwrap();
                s.must_persist().await;
                s.set_custom("cart", json!("o".repeat(n))).await.to_string()
            }))
            .route("/who", get(|s: AuthSession| async move {
                let d = s.data().await;
                let who = d.auth_state.authenticated_user_id().map(|u| if *u == uid("u1") { "alice" } else { "bob" });
                format!("{} cart={}", who.unwrap_or("guest"), d.custom["cart"].as_str().map_or(0, str::len))
            })),
        sessions,
    )
}

async fn fill(app: &Router, cookie: &str, n: usize) {
    let request = Request::get("/fill")
        .header(header::COOKIE, cookie)
        .header("x-n", n.to_string());
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 99)
        .await
        .unwrap();
    assert_eq!(&body[..], b"true");
}

/// A directory that binds anyone, a member of this many groups.
struct MemberOf(usize);
impl LdapProvider for MemberOf {
    fn verify_bind<'a>(
        &'a self,
        _: &'a str,
        dn: &'a str,
        _: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<LdapBindResult, LdapError>> + Send + 'a>> {
        Box::pin(async move {
            Ok(LdapBindResult {
                bind_dn: dn.to_owned(),
                groups: vec!["g".repeat(100); self.0],
            })
        })
    }
    fn build_bind_dn(&self, _: &str) -> String {
        "uid=alice,dc=example".to_owned()
    }
}

/// An LDAP login of a member of 150 groups while another request stores a cart
/// of `n` bytes, on a store whose row leaves 20,000 bytes, with no cap: what the
/// login answered, who the session is then, and the rows refused for their
/// size.
async fn ldap_raced(n: usize) -> (String, String, u64) {
    let clock = test_clock();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let store = crate::session::storage::sqlite::SqliteSessionStore::plaintext_insecure(pool)
        .with_clock(Arc::new(clock.clone()))
        .with_max_payload(LIBRARY_ROW_BYTES + 20_000);
    store.init_schema().await.unwrap();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            FactorConfig::LdapBind(LdapBindFactorConfig { bind_dn: None }),
        )
        .with_method(
            &uid("u1"),
            AuthMethod::sequential("ldap", vec![FactorKind::LdapBind], user_scope()),
        );
    let service = Arc::new(
        AuthnService::builder(identity, factors)
            .with_clock(clock.clone())
            .with_ldap(MemberOf(150))
            .with_preserved_custom_keys(["cart"])
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default())),
    );
    let recorder = Arc::new(crate::testing::RecordingMetrics::default());
    let metrics = crate::metrics::MetricSinks::noop().with_session(recorder.clone());
    let sessions = || {
        Sessions::without_registry_insecure(store.clone(), key(), UnrecordedSessionEnds::insecure())
            .with_clock(clock.clone())
            .with_metrics(metrics.clone())
            .with_max_custom_bytes(0)
    };
    let app = plain(sessions());
    let other = app.clone();
    let begin = service.clone();
    let ldap = serve_session_only(
        Router::new()
            .route(
                "/begin-login",
                get(move |s: AuthSession| async move {
                    format!("{:?}", begin.begin_login("alice", "default", &s).await)
                }),
            )
            .route(
                "/verify",
                get(move |s: AuthSession, h: HeaderMap| async move {
                    fill(&other, h[header::COOKIE].to_str().unwrap(), n).await;
                    let pw = FactorCredential::Password(ZeroizedString::new("whatever"));
                    format!("{:?}", service.verify_factor(&pw, &s).await)
                }),
            ),
        sessions(),
    );
    let (_, cookie, _) = ask(&app, "/begin", None).await;
    let (_, cookie, said) = ask(&ldap, "/begin-login", Some(&cookie)).await;
    assert!(said.starts_with("Ok(FactorRequired"), "{said}");
    let (_, set, said) = ask(&ldap, "/verify", Some(&cookie)).await;
    let (_, _, who) = ask(&app, "/who", Some(&set)).await;
    (said, who, recorder.count("session_row_too_large"))
}

/// The control: small enough, both are kept.
#[tokio::test]
async fn groups_and_a_small_concurrent_write_are_both_kept() {
    let held = ("Ok(Authenticated)".into(), "alice cart=100".into(), 0);
    assert_eq!(ldap_raced(100).await, held);
}

/// The groups and the other request's cart fit the row each, and not together.
/// The login was answered, so it stands and the cart goes; before, the store
/// refused the row and the session ended behind the answer.
#[tokio::test]
async fn groups_and_a_concurrent_write_leave_a_row_the_store_takes() {
    let held = ("Ok(Authenticated)".into(), "alice cart=0".into(), 0);
    assert_eq!(ldap_raced(18_000).await, held);
}

/// The cap was lowered: a request that loaded the old bag clears it, and not
/// what another request stored within the present cap meanwhile, whether or not
/// it rotates the session.
#[tokio::test]
async fn clearing_past_the_cap_keeps_what_another_request_stored_within_it() {
    for rotates in [false, true] {
        let store = MemorySessionStore::new();
        let sessions = |cap| {
            Sessions::without_registry_insecure(
                store.clone(),
                key(),
                UnrecordedSessionEnds::insecure(),
            )
            .with_max_custom_bytes(cap)
        };
        let (before, now) = (plain(sessions(5_000)), plain(sessions(200)));
        let (_, cookie, _) = ask(&before, "/ticket", None).await;
        fill(&before, &cookie, 4_000).await;
        let other = now.clone();
        let mine = serve_session_only(
            Router::new().route(
                "/mine",
                get(move |s: AuthSession, h: HeaderMap| async move {
                    fill(&other, h[header::COOKIE].to_str().unwrap(), 50).await;
                    s.remove_custom("ticket").await;
                    if rotates {
                        s.regenerate().await;
                    }
                }),
            ),
            sessions(200),
        );
        let (_, set, _) = ask(&mine, "/mine", Some(&cookie)).await;
        let (_, _, who) = ask(&now, "/who", Some(if rotates { &set } else { &cookie })).await;
        assert_eq!(who, "guest cart=50", "rotates: {rotates}");
    }
}

/// A rotated session past a lowered cap is stored without the bag.
#[tokio::test]
async fn a_rotation_clears_a_bag_past_the_cap() {
    let store = MemorySessionStore::new();
    let sessions = |cap| {
        Sessions::without_registry_insecure(store.clone(), key(), UnrecordedSessionEnds::insecure())
            .with_max_custom_bytes(cap)
    };
    let (_, cookie, _) = ask(&plain(sessions(5_000)), "/begin", None).await;
    fill(&plain(sessions(5_000)), &cookie, 4_000).await;
    let mine = serve_session_only(
        Router::new()
            .route(
                "/required",
                get(|s: AuthSession| async move {
                    s.must_persist().await;
                    s.regenerate().await;
                }),
            )
            .route(
                "/rotate",
                get(|s: AuthSession| async move { s.regenerate().await }),
            ),
        sessions(200),
    );
    let (_, set, _) = ask(&mine, "/rotate", Some(&cookie)).await;
    let who = ask(&plain(sessions(5_000)), "/who", Some(&set)).await.2;
    assert_eq!(who, "guest cart=0");
    fill(&plain(sessions(5_000)), &set, 4_000).await;
    let (status, _, _) = ask(&mine, "/required", Some(&set)).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "the loss is told"
    );
}

fn alice() -> RequestAuthnService<MockIdentityStore, MockFactorStore> {
    let clock = test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), password_config("Pw-12345678"))
        .with_method(&uid("u1"), password_method());
    AuthnService::builder(identity, factors)
        .with_clock(clock)
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

/// A session past a lowered cap is not shut out of a login, a signup or a
/// step-up: each clears the bag, as any write of the session does, where a
/// login refused for want of room wrote nothing and was refused again.
#[tokio::test]
async fn a_session_past_a_lowered_cap_can_begin_a_flow() {
    for path in ["/login", "/signup", "/step-up"] {
        let store = MemorySessionStore::new();
        let sessions = |cap| {
            Sessions::without_registry_insecure(
                store.clone(),
                key(),
                UnrecordedSessionEnds::insecure(),
            )
            .with_clock(test_clock())
            .with_max_custom_bytes(cap)
        };
        let service = Arc::new(alice());
        let (login, signup, step_up) = (service.clone(), service.clone(), service);
        let app = |cap| {
            let (login, signup, step_up) = (login.clone(), signup.clone(), step_up.clone());
            serve_session_only(
                Router::new()
                    .route(
                        "/in",
                        get(|s: AuthSession| async move {
                            s.set_authenticated(uid("u1"), tid("t1"), start()).await;
                            let key = s.session_key().await;
                            s.sign_in_recorded(key).await;
                        }),
                    )
                    .route(
                        "/login",
                        get(move |s: AuthSession| async move {
                            login
                                .begin_login("alice", "default", &s)
                                .await
                                .is_ok()
                                .to_string()
                        }),
                    )
                    .route(
                        "/signup",
                        get(move |s: AuthSession| async move {
                            let new = test_user("u9", "newcomer");
                            signup
                                .begin_signup(new, None, "default", &s)
                                .await
                                .is_ok()
                                .to_string()
                        }),
                    )
                    .route(
                        "/step-up",
                        get(move |s: AuthSession| async move {
                            step_up
                                .begin_step_up(&s, vec![FactorKind::Password])
                                .await
                                .is_ok()
                                .to_string()
                        }),
                    ),
                sessions(cap),
            )
        };
        let first = if path == "/step-up" { "/in" } else { "/begin" };
        let (_, cookie, _) = if first == "/in" {
            ask(&app(5_000), first, None).await
        } else {
            ask(&plain(sessions(5_000)), first, None).await
        };
        fill(&plain(sessions(5_000)), &cookie, 4_000).await;
        let (status, _, begun) = ask(&app(1_000), path, Some(&cookie)).await;
        assert_eq!((status, begun.as_str()), (StatusCode::OK, "true"), "{path}");
    }
}

/// The length of the sealed row of `session`.
async fn sealed_len(session: &AuthSession) -> usize {
    36 + rmp_serde::to_vec_named(&session.data().await)
        .unwrap()
        .len()
}

/// A signup keeps no status of the caller's, whose reason has any length.
#[tokio::test]
async fn a_signup_row_is_within_what_the_library_counts() {
    use crate::authn::types::{EntityState, StatusCause, StatusDetail};
    for identifier in ["newcomer", "alice"] {
        let session = crate::testing::test_session();
        let mut user = test_user("u9", identifier);
        user.status = EntityState::Suspended(StatusDetail {
            cause: StatusCause::Administrative,
            reason: Arc::from("r".repeat(20_000)),
            since: start(),
            until: None,
        });
        alice()
            .begin_signup(user, None, "default", &session)
            .await
            .unwrap();
        let len = sealed_len(&session).await;
        assert!(len <= LIBRARY_ROW_BYTES, "{identifier}: {len}");
    }
}

/// A factor named again and again for a step-up is one alternative.
#[tokio::test]
async fn a_step_up_row_is_within_what_the_library_counts() {
    let session = session_for(&test_user("u1", "alice")).await;
    session.handle().0.write().await.custom_limits =
        CustomLimits::within_row(1_000, Some(1_000 + LIBRARY_ROW_BYTES)).unwrap();
    let many = vec![FactorKind::Password; 5_000];
    alice()
        .begin_step_up(&session, many)
        .await
        .expect("accepted");
    let len = sealed_len(&session).await;
    assert!(len <= 1_000 + LIBRARY_ROW_BYTES, "{len}");
}

/// A rotated session that takes a value while another request fills the bag: what this
/// request set is lost at the take, and the required write says so.
#[tokio::test]
async fn a_loss_at_a_take_after_a_rotation_is_told() {
    let store = MemorySessionStore::new();
    let sessions = || {
        Sessions::without_registry_insecure(store.clone(), key(), UnrecordedSessionEnds::insecure())
            .with_max_custom_bytes(200)
    };
    let app = plain(sessions());
    let other = app.clone();
    let mine = serve_session_only(
        Router::new().route(
            "/mine",
            get(move |s: AuthSession, h: HeaderMap| async move {
                s.must_persist().await;
                assert!(s.set_custom("mine", json!("m".repeat(100))).await);
                fill(&other, h[header::COOKIE].to_str().unwrap(), 120).await;
                s.regenerate().await;
                assert_eq!(s.take_custom("ticket").await, Some(json!(1)));
            }),
        ),
        sessions(),
    );
    let (_, cookie, _) = ask(&app, "/ticket", None).await;
    assert_eq!(
        ask(&mine, "/mine", Some(&cookie)).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

/// LDAP as the first of two steps, and another request's cart meanwhile: the
/// cart goes and the record of the login stays, which the second step needs.
#[tokio::test]
async fn a_two_step_login_goes_on_after_the_clearing_at_its_first_step() {
    let clock = test_clock();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let store = crate::session::storage::sqlite::SqliteSessionStore::plaintext_insecure(pool)
        .with_clock(Arc::new(clock.clone()))
        .with_max_payload(LIBRARY_ROW_BYTES + 20_000);
    store.init_schema().await.unwrap();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(
            user_scope(),
            FactorConfig::LdapBind(LdapBindFactorConfig { bind_dn: None }),
        )
        .with_factor(user_scope(), password_config("Pw-12345678"))
        .with_method(
            &uid("u1"),
            AuthMethod::sequential(
                "two",
                vec![FactorKind::LdapBind, FactorKind::Password],
                user_scope(),
            ),
        );
    let service = Arc::new(
        AuthnService::builder(identity, factors)
            .with_clock(clock.clone())
            .with_ldap(MemberOf(150))
            .with_preserved_custom_keys(["cart"])
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default())),
    );
    let sessions = || {
        Sessions::without_registry_insecure(store.clone(), key(), UnrecordedSessionEnds::insecure())
            .with_clock(clock.clone())
            .with_max_custom_bytes(0)
    };
    let app = plain(sessions());
    let other = app.clone();
    let (begin, raced, next) = (service.clone(), service.clone(), service);
    let ldap = serve_session_only(
        Router::new()
            .route(
                "/begin-login",
                get(move |s: AuthSession| async move {
                    format!("{:?}", begin.begin_login("alice", "default", &s).await)
                }),
            )
            .route(
                "/raced",
                get(move |s: AuthSession, h: HeaderMap| async move {
                    fill(&other, h[header::COOKIE].to_str().unwrap(), 18_000).await;
                    let pw = FactorCredential::Password(ZeroizedString::new("Pw-12345678"));
                    format!("{:?}", raced.verify_factor(&pw, &s).await)
                }),
            )
            .route(
                "/next",
                get(move |s: AuthSession| async move {
                    let pw = FactorCredential::Password(ZeroizedString::new("Pw-12345678"));
                    format!("{:?}", next.verify_factor(&pw, &s).await)
                }),
            ),
        sessions(),
    );
    let (_, cookie, _) = ask(&app, "/begin", None).await;
    let (_, cookie, said) = ask(&ldap, "/begin-login", Some(&cookie)).await;
    assert!(said.starts_with("Ok(FactorRequired"), "{said}");
    let (_, set, said) = ask(&ldap, "/raced", Some(&cookie)).await;
    assert!(said.starts_with("Ok(FactorRequired"), "{said}");
    let cookie = if set.is_empty() { cookie } else { set };
    let (_, _, said) = ask(&ldap, "/next", Some(&cookie)).await;
    assert!(
        said.starts_with("Ok(Authenticated"),
        "the step after the raced one: {said}"
    );
}

/// A passkey login begun on a session past a lowered cap.
#[cfg(feature = "fido2")]
#[tokio::test]
async fn a_session_past_a_lowered_cap_can_begin_a_passkey_login() {
    let service = AuthnService::builder(MockIdentityStore::new(), MockFactorStore::new())
        .with_clock(test_clock())
        .with_fido2(axess_factors::fido2::DefaultFido2Provider::new(
            webauthn_rs::prelude::WebauthnBuilder::new(
                "localhost",
                &"https://localhost:8443".parse().unwrap(),
            )
            .unwrap()
            .build()
            .unwrap(),
        ))
        .build()
        .with_audit_context(RequestAudit::for_test(AuditContext::default()));
    let begin = async |n: usize| {
        let session = crate::testing::test_session();
        {
            let mut guard = session.handle().0.write().await;
            guard.custom_limits = CustomLimits::cap(2_000);
            guard.data.custom = json!({ "cart": "c".repeat(n) });
        }
        let first = service.begin_discoverable_login(&session).await.map(drop);
        let again = service.begin_discoverable_login(&session).await.map(drop);
        (format!("{first:?}"), format!("{again:?}"))
    };
    let ok = ("Ok(())".to_owned(), "Ok(())".to_owned());
    assert_eq!(begin(10).await, ok, "control");
    assert_eq!(begin(4_000).await, ok, "past the lowered cap");
}

/// A sink that keeps the reason of each ending it is told.
#[derive(Default)]
struct Told(std::sync::Mutex<Vec<&'static str>>);
impl crate::session::SessionEndAudit for Told {
    fn session_ended<'a>(
        &'a self,
        ended: &'a crate::session::LayerSessionEnded,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.0.lock().unwrap().push(ended.reason.as_str());
        Box::pin(async { Ok(()) })
    }
}

/// A row stored under a higher limit than the store has now is ended like any
/// other: recorded once and removed, where the claim was refused for the size.
#[tokio::test]
async fn a_session_whose_row_is_past_the_limit_can_be_ended() {
    let clock = test_clock();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let store =
        crate::session::storage::sqlite::SqliteSessionStore::plaintext_insecure(pool.clone())
            .with_clock(Arc::new(clock.clone()));
    store.init_schema().await.unwrap();
    let told = Arc::new(Told::default());
    let sessions = |max| {
        Sessions::without_registry_insecure(
            store.clone().with_max_payload(max),
            key(),
            told.clone(),
        )
        .with_clock(clock.clone())
        .with_max_custom_bytes(0)
        .with_max_session_age(Some(std::time::Duration::from_secs(60)))
    };
    let login = serve_session_only(
        Router::new().route(
            "/in",
            get(|s: AuthSession| async move {
                s.set_authenticated(uid("u1"), tid("t1"), start()).await;
                let key = s.session_key().await;
                s.sign_in_recorded(key).await;
            }),
        ),
        sessions(100_000),
    );
    let (_, cookie, _) = ask(&login, "/in", None).await;
    fill(&plain(sessions(100_000)), &cookie, 30_000).await;
    let (row,): (String,) = sqlx::query_as("SELECT id FROM sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    clock.advance_secs(61);
    let now = plain(sessions(LIBRARY_ROW_BYTES + 1_000));
    for _ in 0..2 {
        assert_eq!(ask(&now, "/who", Some(&cookie)).await.2, "guest cart=0");
    }
    assert_eq!(told.0.lock().unwrap().len(), 1, "recorded once");
    let left = sqlx::query("SELECT 1 FROM sessions WHERE id = ?1")
        .bind(&row)
        .fetch_optional(&pool);
    assert!(left.await.unwrap().is_none(), "removed");
}

/// A session whose row is past the store's limit and whose ending cannot be
/// recorded goes on, and still says which tenant's provider it logged in
/// through.
#[cfg(feature = "oauth")]
#[tokio::test]
async fn an_ending_that_is_taken_back_keeps_the_login_tenant() {
    use axess_factors::oauth::keys::LOGIN_TENANT;
    struct Down;
    impl crate::session::SessionEndAudit for Down {
        fn session_ended<'a>(
            &'a self,
            _: &'a crate::session::LayerSessionEnded,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Err("down".to_owned()) })
        }
    }
    let clock = test_clock();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let store = crate::session::storage::sqlite::SqliteSessionStore::plaintext_insecure(pool)
        .with_clock(Arc::new(clock.clone()));
    store.init_schema().await.unwrap();
    let sessions = |max| {
        Sessions::without_registry_insecure(
            store.clone().with_max_payload(max),
            key(),
            Arc::new(Down),
        )
        .with_clock(clock.clone())
        .with_max_custom_bytes(0)
        .with_max_session_age(Some(std::time::Duration::from_secs(60)))
    };
    let routes = || {
        Router::new()
            .route(
                "/in",
                get(|s: AuthSession| async move {
                    s.set_authenticated(uid("u1"), tid("t1"), start()).await;
                    let key = s.session_key().await;
                    s.sign_in_recorded(key).await;
                    s.set_login_tenant(json!({"provider": "sso"})).await;
                    s.session_key().await.to_string()
                }),
            )
            .route("/any", get(|_: AuthSession| async {}))
    };
    let before = serve_session_only(routes(), sessions(100_000));
    let (_, cookie, row) = ask(&before, "/in", None).await;
    fill(&plain(sessions(100_000)), &cookie, 30_000).await;
    clock.advance_secs(61);
    let now = serve_session_only(routes(), sessions(LIBRARY_ROW_BYTES + 1_000));
    ask(&now, "/any", Some(&cookie)).await;

    let kept = store.load(&row.parse().unwrap()).await.unwrap();
    let kept = kept.expect("the session goes on");
    assert_eq!(kept.custom[LOGIN_TENANT], json!({"provider": "sso"}));
    assert_eq!(kept.custom.get("cart"), None, "claimed without the rest");
}
