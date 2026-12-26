//! A resource id is the one path value, taken whole. The properties drive
//! the gate itself: `require_authz!` on a route behind a session layer, over
//! an entity provider that records the resource it is asked about. For any
//! value sent percent-encoded as the route's parameter, the resource has the
//! template's type and its id reads back as the value, character for
//! character, so two values name one resource only when they are equal.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axess_core::authn::{AuthnService, TenantId, UserId};
use axess_core::authz::{AuthzGates, PolicyStore, ProviderError, RequestEntityProvider};
use axess_core::axum::Router;
use axess_core::axum::body::Body;
use axess_core::axum::http::{Request, StatusCode, header};
use axess_core::axum::routing::{get, post};
use axess_core::session::store::MemorySessionStore;
use axess_core::session::{Sessions, UnrecordedSessionEnds};
use axess_core::stack::{SessionOnly, Stacked};
use axess_core::testing::{AuthSessionTestExt, MockClock, MockFactorStore, MockIdentityStore};
use axess_core::{AuthSession, ReadOnlySession, SystemRng};
use cedar_policy::{Entities, EntityUid};
use proptest::prelude::*;
use tower::ServiceExt;

const POLICY: &str = r#"permit (principal, action == App::Action::"View", resource);"#;

const SCHEMA: &str = r#"{"App": {"entityTypes": {"User": {}, "Doc": {}, "Ledger": {}},
    "actions": {"View": {"appliesTo": {"principalTypes": ["User"],
    "resourceTypes": ["Doc", "Ledger"]}}}}}"#;

/// The route prefixes the properties send to, each gated on a template
/// whose id is its one parameter, and the type each template names in the
/// namespace `App`: `Doc:{id}`, `Sub::Doc:{id}` and `Ledger:{id}`. The
/// properties read the resource each gate asks the provider about, which it
/// names before the policies decide, so the schema need not hold every type.
const ROUTES: [(&str, &str); 3] = [
    ("/doc/", "App::Doc"),
    ("/sub/", "App::Sub::Doc"),
    ("/ledger/", "App::Ledger"),
];

/// The type and the id of every resource the provider was asked about.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// Records the resource and builds no entity: the policy reads none.
struct Recording(Seen);

impl RequestEntityProvider for Recording {
    fn entities_for<'a>(
        &'a self,
        session: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        action: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        // Only the resource is recorded.
        let _ = (session, principal, action);
        self.0.lock().expect("not poisoned").push((
            resource.type_name().to_string(),
            resource.id().unescaped().to_owned(),
        ));
        Box::pin(async { Ok(Entities::empty()) })
    }
}

/// The gated routes, the runtime they run on and the cookie of a session
/// signed in on them.
struct Gate {
    rt: tokio::runtime::Runtime,
    app: Router,
    cookie: String,
    seen: Seen,
}

impl Gate {
    fn new() -> Self {
        let clock = MockClock::at_reference();
        let validator = AuthnService::builder(
            MockIdentityStore::new().with_clock(clock.clone()),
            MockFactorStore::new(),
        )
        .with_clock(clock.clone())
        .build()
        .session_validator();
        let seen = Seen::default();
        let store = Arc::new(PolicyStore::from_text(POLICY, SCHEMA).expect("the policy parses"));
        let gates = AuthzGates::new(
            store,
            Arc::new(Recording(Arc::clone(&seen))),
            None,
            validator,
            "App",
        )
        .expect("the policy does not read `context`");
        let sessions = Sessions::without_registry_insecure(
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            axess_core::testing::test_signing_key(42),
            UnrecordedSessionEnds::insecure(),
        )
        .with_clock(clock.clone())
        .with_ttl(Duration::from_secs(3600))
        .with_secure(false);
        let routes: Router<Stacked<SessionOnly>> = Router::new().route(
            "/login",
            post(|session: AuthSession| async move {
                session
                    .set_authenticated(
                        UserId::new(&SystemRng),
                        TenantId::new(&SystemRng),
                        MockClock::reference_time(),
                    )
                    .await;
                StatusCode::NO_CONTENT
            }),
        );
        let routes = axess_core::route_gate!(routes, "/doc/{id}",
            get(|| async { "ok" }) => require_authz!(gates, "View", "Doc:{id}"),
        );
        let routes = axess_core::route_gate!(routes, "/sub/{id}",
            get(|| async { "ok" }) => require_authz!(gates, "View", "Sub::Doc:{id}"),
        );
        let routes = axess_core::route_gate!(routes, "/ledger/{id}",
            get(|| async { "ok" }) => require_authz!(gates, "View", "Ledger:{id}"),
        );
        let app = axess_core::testing::fixtures::serve_session_only(routes, sessions);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let login = Request::post("/login")
            .body(Body::empty())
            .expect("a valid request");
        let response = rt.block_on(app.clone().oneshot(login)).expect("infallible");
        assert_eq!(
            response.status(),
            StatusCode::NO_CONTENT,
            "the login answers"
        );
        let cookie = response.headers()[header::SET_COOKIE]
            .to_str()
            .expect("the cookie is text")
            .split(';')
            .next()
            .expect("the cookie has a value")
            .to_owned();
        Self {
            rt,
            app,
            cookie,
            seen,
        }
    }

    /// The resources the gate under `prefix` asked the provider about for
    /// `value`, sent with every byte percent-encoded.
    fn resources(&self, prefix: &str, value: &str) -> Vec<(String, String)> {
        self.seen.lock().expect("not poisoned").clear();
        let encoded: String = value.bytes().map(|b| format!("%{b:02X}")).collect();
        let request = Request::get(format!("{prefix}{encoded}"))
            .header(header::COOKIE, &self.cookie)
            .body(Body::empty())
            .expect("a percent-encoded path is a valid target");
        self.rt
            .block_on(self.app.clone().oneshot(request))
            .expect("infallible");
        std::mem::take(&mut *self.seen.lock().expect("not poisoned"))
    }

    /// The one resource the gate under `prefix` names for `value`. An empty
    /// value names no route (`/doc/` matches none), so no resource.
    fn resource(&self, prefix: &str, value: &str) -> Option<(String, String)> {
        let mut seen = self.resources(prefix, value);
        assert!(seen.len() <= 1, "{prefix}{value:?}: {seen:?}");
        seen.pop()
    }
}

/// For any value, each gate's resource has its template's type, and its id
/// is the value.
#[test]
fn any_value_is_the_whole_id_of_the_templates_type() {
    let gate = Gate::new();
    proptest!(|(value in any::<String>())| {
        for (prefix, type_name) in ROUTES {
            let expected = (!value.is_empty()).then(|| (type_name.to_owned(), value.clone()));
            prop_assert_eq!(gate.resource(prefix, &value), expected, "{}", prefix);
        }
    });
}

/// Two values name one resource only when they are equal.
#[test]
fn two_values_name_one_resource_only_when_they_are_equal() {
    let gate = Gate::new();
    proptest!(|(a in any::<String>(), b in any::<String>())| {
        let same = gate.resource("/doc/", &a) == gate.resource("/doc/", &b);
        prop_assert_eq!(same, a == b);
    });
}

/// The values an application's ids hold, and those that once split an id
/// or named another type, each read back whole.
#[test]
fn ids_with_separators_quotes_and_type_names_read_back_whole() {
    let gate = Gate::new();
    let long = "a\u{6587}\u{1F980}".repeat(100);
    for value in [
        "doc:tpl:product-catalogue",
        "a/b",
        "%2F",
        "t1/x",
        "t1:x",
        "x}{y",
        "{id}",
        "{$tenant}",
        "Platform::global",
        r#"App::Platform::"global""#,
        r#"a" } \u{41}"#,
        " a value with spaces ",
        long.as_str(),
    ] {
        for (prefix, type_name) in ROUTES {
            assert_eq!(
                gate.resource(prefix, value),
                Some((type_name.to_owned(), value.to_owned())),
                "{prefix}"
            );
        }
    }
}
