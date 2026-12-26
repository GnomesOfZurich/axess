//! A login under a store and registry that fail one call of it: whichever
//! call that is, a login whose password was replaced while it ran signs
//! nobody in.
//!
//! cargo test -p axess-core --no-default-features --features testing,memory \
//!   --test login_faults

#![cfg(feature = "testing")]

use axess_core::authn::factor::{FactorConfig, FactorCredential, ZeroizedString};
use axess_core::authn::service::AuthnService;
use axess_core::authn::store::FactorStore as _;
use axess_core::authn::{AuditContext, RequestAudit};
use axess_core::session::{
    UnrecordedSessionEnds,
    extractor::AuthSession,
    layer::Sessions,
    store::{MemorySessionRegistry, MemorySessionStore},
};
use axess_core::testing::faults::{Call, FaultKind, Faults, every_fault};
use axess_core::testing::fixtures::{
    password_config, password_method, serve_session_only, test_clock, test_tenant, test_user, uid,
    user_scope,
};
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp};
use axess_core::testing::store_double::StoreDouble;
use axess_core::testing::test_signing_key;
use axum::{
    Router,
    body::Body,
    http::{Request, header},
    routing::get,
};
use std::sync::Arc;
use tower::ServiceExt;

async fn open(app: &Router, cookie: &mut Option<String>, path: &str) -> String {
    let mut request = Request::get(path);
    if let Some(cookie) = &cookie {
        request = request.header(header::COOKIE, cookie);
    }
    let request = request.body(Body::empty()).unwrap();
    let answer = app.clone().oneshot(request).await.unwrap();
    if let Some(set) = answer.headers().get(header::SET_COOKIE) {
        *cookie = set.to_str().unwrap().split(';').next().map(str::to_owned);
    }
    let body = axum::body::to_bytes(answer.into_body(), 4096)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// Signs `alice` in with a password that is replaced by `replaced` after it
/// was verified, at the moment her session is registered. Answers who the
/// next request is. The passwords come hashed: a sweep signs in many times,
/// and hashing is slow by design.
async fn login(faults: Faults, stored: FactorConfig, replaced: Option<FactorConfig>) -> String {
    let clock = test_clock();
    let identity = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_tenant(test_tenant())
        .with_user(test_user("u1", "alice"));
    let factors = MockFactorStore::new()
        .with_factor(user_scope(), stored)
        .with_method(&uid("u1"), password_method());
    let store = StoreDouble::over(MemorySessionStore::new().with_clock(Arc::new(clock.clone())))
        .before(faults.store_hook());
    let fail = faults.registry_hook();
    let stored = factors.clone();
    let registry =
        RegistryDouble::over(MemorySessionRegistry::new().with_clock(Arc::new(clock.clone())))
            .before(move |call, inner| {
                let replaced = replaced
                    .clone()
                    .filter(|_| call.op() == RegistryOp::Register);
                let step = fail(call, inner);
                let stored = stored.clone();
                async move {
                    if let Some(replaced) = replaced {
                        stored.save_factor(&user_scope(), replaced).await.unwrap();
                    }
                    step.await
                }
            });
    let service = Arc::new(
        AuthnService::builder(identity, factors)
            .with_clock(clock.clone())
            .with_registry(registry)
            .allow_plaintext_factor_secrets()
            .build()
            .with_audit_context(RequestAudit::for_test(AuditContext::default())),
    );
    let sessions = Sessions::without_registry_insecure(
        store,
        test_signing_key(9),
        UnrecordedSessionEnds::insecure(),
    )
    .with_secure(false)
    .with_clock(clock);
    let begin = service.clone();
    let app = serve_session_only(
        Router::new()
            .route(
                "/begin",
                get(move |session: AuthSession| async move {
                    let begun = begin.begin_login("alice", "default", &session).await;
                    format!("{begun:?}")
                }),
            )
            .route(
                "/verify",
                get(move |session: AuthSession| async move {
                    let password = FactorCredential::Password(ZeroizedString::new("Sample2+"));
                    format!("{:?}", service.verify_factor(&password, &session).await)
                }),
            )
            .route(
                "/whoami",
                get(|session: AuthSession| async move {
                    if session.is_authenticated().await {
                        "signed in"
                    } else {
                        "guest"
                    }
                }),
            ),
        sessions,
    );
    let mut cookie = None;
    open(&app, &mut cookie, "/begin").await;
    faults.during(open(&app, &mut cookie, "/verify")).await;
    open(&app, &mut cookie, "/whoami").await
}

#[tokio::test]
async fn a_replaced_password_signs_nobody_in_whichever_call_fails() {
    let (stored, replaced) = (password_config("Sample2+"), password_config("Another-9+"));
    let sweep = every_fault(&FaultKind::ANSWERED, |faults| {
        login(faults, stored.clone(), Some(replaced.clone()))
    })
    .await;
    assert_eq!(sweep.healthy, "guest");
    println!("{} failed calls", sweep.failed.len());
    let of_store = |call| matches!(call, Call::Store(_));
    assert!(sweep.failed.iter().any(|(fault, _)| of_store(fault.call)));
    assert!(sweep.failed.iter().any(|(fault, _)| !of_store(fault.call)));
    let let_in: Vec<_> = sweep
        .failed
        .iter()
        .filter(|(_, who)| who != "guest")
        .collect();
    assert!(let_in.is_empty(), "let in by {let_in:?}");
}

/// The control: the same login with a password that stays signs in.
#[tokio::test]
async fn a_password_that_stays_signs_in() {
    let stored = password_config("Sample2+");
    assert_eq!(login(Faults::default(), stored, None).await, "signed in");
}
