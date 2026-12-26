//! The limit of sessions per user behind a session layer, which applies it
//! once a login stands: whatever the request did after the login, whoever the
//! session is at its end, and whether the layer or the service alone holds the
//! registry.

#![cfg(all(feature = "testing", feature = "memory", feature = "oauth"))]

use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axess_clock::Clock;
use axess_core::authn::factor::FactorKind;
use axess_core::authn::service::{AuthnService, FactorOutcome};
use axess_core::authn::store::AuthMethod;
use axess_core::authn::types::AuthnScope;
use axess_core::authn::{AuditContext, FederatedProvider, RequestAudit};
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::{MemorySessionRegistry, MemorySessionStore, SessionRegistry};
use axess_core::session::{
    LayerSessionEnded, SessionEndAudit, SessionId, SessionKey, Sessions, UnknownLiveness,
};
use axess_core::stack::AuthGate;
use axess_core::stack::prelude::*;
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::oauth_provider::{BegunFor, FinishedLogin, leave_finished_login};
use axess_core::testing::registry_double::{RegistryDouble, RegistryOp, Step};
use axess_core::testing::test_signing_key;
use axess_core::testing::{MockClock, MockRng};
use axess_factors::oauth::OAuthClaims;
use axess_testing::mock_tracing::LineCapture;
use axess_testing::stall::{Gate, abort_inside, eventually};
use axum::{
    Router,
    body::Body,
    extract::Path,
    http::{Request, header},
    routing::get,
};
use tokio::sync::Barrier;
use tower::ServiceExt;
use tracing::Instrument as _;

/// Who holds the registry the sessions stand in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldBy {
    LayerAndService,
    ServiceOnly,
}

const HOLDERS: [HeldBy; 2] = [HeldBy::LayerAndService, HeldBy::ServiceOnly];

/// Every way alice signs in: by her password, by it in a handler that gives
/// the session another key afterwards, and through a provider.
const LOGINS: [&str; 4] = ["/login", "/login-rotate", "/login-regenerate", "/provider"];

/// What the provider vouches for alice with.
fn claims(sid: Option<&str>) -> OAuthClaims {
    OAuthClaims {
        provider: Arc::from("idp"),
        subject: "idp-alice".to_owned(),
        email: None,
        email_verified: None,
        name: None,
        groups: vec![],
        roles: vec![],
        access_token: None,
        refresh_token: None,
        oidc_sid: sid.map(str::to_owned),
        id_token_hint: None,
        additional_claims: serde_json::Value::Null,
        nonce: None,
        dpop_key: None,
    }
}

/// The reasons the layer recorded for the sessions it ended.
#[derive(Default)]
struct Ends(Mutex<Vec<&'static str>>);

impl SessionEndAudit for Ends {
    fn session_ended<'a>(
        &'a self,
        ended: &'a LayerSessionEnded,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.0.lock().unwrap().push(ended.reason.as_str());
            Ok(())
        })
    }
}

struct World {
    app: Router,
    registry: MemorySessionRegistry,
    people: MockIdentityStore,
    ends: Arc<Ends>,
    clock: MockClock,
}

impl World {
    /// Alice and bob may each have `limit` sessions, in the registry
    /// `double` makes of the one that holds them.
    fn new(
        held_by: HeldBy,
        limit: usize,
        double: impl FnOnce(RegistryDouble) -> RegistryDouble,
    ) -> Self {
        let clock = common::test_clock();
        let registry = MemorySessionRegistry::new().with_clock(Arc::new(clock.clone()));
        let double = double(RegistryDouble::over(registry.clone()));
        let people = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(common::test_tenant())
            .with_user(common::test_user("u1", "alice"))
            .with_user(common::test_user("u2", "bob"));
        let mut factors = MockFactorStore::new();
        for user in ["u1", "u2"] {
            let scope = AuthnScope::User {
                tenant_id: common::tid("t1"),
                user_id: common::uid(user),
            };
            let method =
                AuthMethod::sequential("password", vec![FactorKind::Password], scope.clone());
            factors = factors
                .with_factor(scope, common::password_config("Sample2+"))
                .with_method(&common::uid(user), method);
        }
        let service = Arc::new(
            AuthnService::builder(people.clone(), factors)
                .with_clock(clock.clone())
                .with_registry(double.clone())
                .with_max_sessions_per_user(NonZeroUsize::new(limit).unwrap())
                .build()
                .with_audit_context(RequestAudit::for_test(AuditContext::default())),
        );
        let ends = Arc::new(Ends::default());
        let (rows, key, sink): (_, _, Arc<dyn SessionEndAudit>) = (
            MemorySessionStore::new().with_clock(Arc::new(clock.clone())),
            test_signing_key(61),
            ends.clone(),
        );
        let layer = match held_by {
            HeldBy::LayerAndService => Sessions::new(rows, key, double.handle(), sink)
                .with_clock(clock.clone())
                .with_unknown_liveness(UnknownLiveness::Accept),
            HeldBy::ServiceOnly => {
                Sessions::without_registry_insecure(rows, key, sink).with_clock(clock.clone())
            }
        }
        .with_secure(false);

        let mut routes = Router::new().route(
            "/valid",
            get(|| async { "valid" }).gate(AuthGate::live(service.session_validator())),
        );
        for (path, name, then) in [
            ("/login", "alice", Then::Nothing),
            ("/login-bob", "bob", Then::Nothing),
            ("/login-rotate", "alice", Then::Rotate),
            ("/login-regenerate", "alice", Then::Regenerate),
            ("/login-impersonate", "alice", Then::ImpersonateBob),
        ] {
            let (service, clock) = (service.clone(), clock.clone());
            let handler = move |session: AuthSession| async move {
                let outcome = service
                    .login_with_password(name, "default", "Sample2+", &session)
                    .await;
                assert!(matches!(outcome, Ok(FactorOutcome::Authenticated)));
                // Refused when another login has ended this one already.
                let done = match then {
                    Then::Nothing => Ok(()),
                    Then::Rotate => service.rotate_session(&session).await,
                    Then::Regenerate => {
                        session.regenerate().await;
                        Ok(())
                    }
                    Then::ImpersonateBob => {
                        let admin = common::test_user("u1", "alice");
                        let target = common::test_user("u2", "bob");
                        // Two of one administrator at once begin at different
                        // times: the entry each stands on is named by it.
                        clock.advance_secs(1);
                        service.begin_impersonation(&admin, &target, &session).await
                    }
                };
                done.map_or("refused", |()| "signed in")
            };
            routes = routes.route(path, get(handler));
        }
        let (provider, now) = (service.clone(), clock.clone());
        let through_a_provider = move |sid: Option<Path<String>>, session: AuthSession| async move {
            let claims = claims(sid.as_ref().map(|sid| sid.as_str()));
            let login = FinishedLogin {
                claims: &claims,
                at: now.now(),
                issuer: Some("https://idp.example.org"),
                kind: FederatedProvider::Custom("idp".to_owned()),
                begun_for: BegunFor::NoTenant,
            };
            leave_finished_login(&session, login).await;
            let alice = common::test_user("u1", "alice");
            let done = provider.complete_oauth_login(&alice, &claims, &session);
            done.await.map_or("refused", |()| "signed in")
        };
        let impersonate = move |session: AuthSession| async move {
            let admin = common::test_user("u1", "alice");
            let target = common::test_user("u2", "bob");
            let begun = service.begin_impersonation(&admin, &target, &session);
            begun.await.map_or("refused", |()| "impersonating")
        };
        let routes = routes
            .route("/provider", get(through_a_provider.clone()))
            .route("/provider/{sid}", get(through_a_provider))
            .route("/impersonate", get(impersonate));
        Self {
            app: common::serve_session_only(routes, layer),
            registry,
            people,
            ends,
            clock,
        }
    }

    fn plain(held_by: HeldBy, limit: usize) -> Self {
        Self::new(held_by, limit, |double| double)
    }

    /// Open `path` from the browser whose cookie is `jar`, which takes the
    /// cookie of the answer.
    async fn open(&self, jar: &mut Option<String>, path: &str) -> String {
        let mut request = Request::get(path);
        if let Some(cookie) = jar.as_deref() {
            request = request.header(header::COOKIE, cookie);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = self.app.clone().oneshot(request).await.unwrap();
        if let Some(set) = answer.headers().get(header::SET_COOKIE) {
            let pair = set.to_str().unwrap().split(';').next().unwrap();
            *jar = Some(pair.to_owned());
        }
        let body = axum::body::to_bytes(answer.into_body(), 1 << 16)
            .await
            .unwrap();
        String::from_utf8(body.to_vec()).unwrap()
    }

    /// Sign in from a new browser at `path`, a second after the one before: the
    /// entry an impersonation stands on is named by the time it began.
    async fn browser(&self, path: &str) -> Option<String> {
        self.clock.advance_secs(1);
        let mut jar = None;
        assert_eq!(self.open(&mut jar, path).await, "signed in");
        jar
    }

    async fn is_valid(&self, jar: &Option<String>) -> bool {
        self.open(&mut jar.clone(), "/valid").await == "valid"
    }

    async fn held(&self, user: &str) -> usize {
        let held = self.registry.active_sessions(&common::uid(user)).await;
        held.unwrap().len()
    }
}

/// What a handler does once it has signed the session in.
#[derive(Clone, Copy)]
enum Then {
    Nothing,
    Rotate,
    Regenerate,
    ImpersonateBob,
}

/// The login over the limit ends the oldest device's session, also when the
/// handler gives the session another key after the login.
#[tokio::test]
async fn a_login_over_the_limit_ends_the_oldest_device() {
    for held_by in HOLDERS {
        for path in LOGINS {
            let world = World::plain(held_by, 2);
            let oldest = world.browser("/login").await;
            let second = world.browser("/login").await;
            let newest = world.browser(path).await;

            let case = format!("{held_by:?}, {path}");
            assert_eq!(world.held("u1").await, 2, "{case}");
            assert!(!world.is_valid(&oldest).await, "{case}: the oldest");
            assert!(world.is_valid(&second).await, "{case}: the second");
            assert!(world.is_valid(&newest).await, "{case}: the newest");
        }
    }
}

/// A second provider login on a session its user is signed in on takes the
/// place of the first, whose entry the finish has yet to end: it counts once,
/// and the other device, signed in longer, stays.
#[tokio::test]
async fn a_provider_login_again_on_the_same_session_ends_no_other_device() {
    for held_by in HOLDERS {
        for first in ["/login", "/provider"] {
            let world = World::plain(held_by, 2);
            let other = world.browser("/login").await;
            let mut again = world.browser(first).await;
            assert_eq!(world.open(&mut again, "/provider").await, "signed in");

            let case = format!("{held_by:?}, {first}");
            assert_eq!(world.held("u1").await, 2, "{case}");
            assert!(world.is_valid(&other).await, "{case}: the other device");
            assert!(world.is_valid(&again).await, "{case}: this one");
        }
    }
}

/// A provider login refused after it registered, as the row of its success
/// could not be written, has ended no other device: a login takes its place
/// under the limit once it stands, and this one never did.
#[tokio::test]
async fn a_provider_login_refused_later_ends_no_other_device() {
    for held_by in HOLDERS {
        let world = World::plain(held_by, 1);
        let other = world.browser("/login").await;
        world.people.arm_record_event_failure();
        world.clock.advance_secs(1);
        let mut refused = None;
        assert_eq!(world.open(&mut refused, "/provider").await, "refused");
        world.people.disarm_record_event_failure();

        let case = format!("{held_by:?}");
        assert_eq!(world.held("u1").await, 1, "{case}");
        assert!(world.is_valid(&other).await, "{case}: the other device");
        assert!(!world.is_valid(&refused).await, "{case}: the refused one");
    }
}

/// An impersonation begun in a request of its own takes the place of the
/// administrator's session in the count: the administrator's other device,
/// signed in longer, stays.
#[tokio::test]
async fn an_impersonation_takes_the_place_of_the_administrators_session() {
    for held_by in HOLDERS {
        let world = World::plain(held_by, 2);
        let other = world.browser("/login").await;
        let mut session = world.browser("/login").await;
        assert_eq!(
            world.open(&mut session, "/impersonate").await,
            "impersonating"
        );

        assert_eq!(world.held("u1").await, 2, "{held_by:?}");
        assert!(
            world.is_valid(&other).await,
            "{held_by:?}: the other device"
        );
        assert!(world.is_valid(&session).await, "{held_by:?}: this one");
    }
}

/// The registry does not move the administrator's session to the impersonation:
/// the session ends, nothing of it is left to count, and the other device stays.
#[tokio::test]
async fn an_impersonation_the_registry_does_not_take_over_leaves_the_other_device() {
    for held_by in HOLDERS {
        let world = World::new(held_by, 2, |double| {
            double.before(move |call, _| async move {
                match call.op() {
                    RegistryOp::MoveSession => Step::Fail("not moved"),
                    _ => Step::Forward,
                }
            })
        });
        let other = world.browser("/login").await;
        let mut session = world.browser("/login").await;
        world.open(&mut session, "/impersonate").await;

        assert!(!world.is_valid(&session).await, "{held_by:?}: this one");
        assert!(
            world.is_valid(&other).await,
            "{held_by:?}: the other device"
        );
        assert_eq!(world.held("u1").await, 1, "{held_by:?}");
    }
}

/// An administrator who has more sessions than the limit, as after it was
/// lowered, is held to it as an impersonation begins, as at a login.
#[tokio::test]
async fn an_impersonation_holds_the_administrator_to_the_limit() {
    for held_by in HOLDERS {
        let world = World::plain(held_by, 2);
        let mut session = world.browser("/login").await;
        for n in [71, 72] {
            let key = SessionKey::of(&SessionId::new(&MockRng::new(n)));
            let (alice, now) = (common::uid("u1"), axess_core::Admission::immediate());
            world.registry.register(&alice, &key, now).await.unwrap();
        }
        assert_eq!(world.held("u1").await, 3);
        assert_eq!(
            world.open(&mut session, "/impersonate").await,
            "impersonating"
        );

        assert_eq!(world.held("u1").await, 2, "{held_by:?}");
        assert!(world.is_valid(&session).await, "{held_by:?}: this one");
    }
}

/// A login that goes on as an impersonation counts for the administrator, by
/// the entry the impersonation stands on, and not for the user impersonated.
/// The entry of the login itself is gone by then and counts for nothing.
#[tokio::test]
async fn an_impersonation_in_the_request_of_the_login_counts_for_the_administrator() {
    for held_by in HOLDERS {
        let world = World::plain(held_by, 2);
        let oldest = world.browser("/login").await;
        let user = [
            world.browser("/login-bob").await,
            world.browser("/login-bob").await,
        ];
        let first = world.browser("/login-impersonate").await;
        assert!(
            world.is_valid(&oldest).await,
            "{held_by:?}: the administrator has two sessions, and may"
        );
        assert_eq!(world.held("u1").await, 2, "{held_by:?}");

        let second = world.browser("/login-impersonate").await;
        assert_eq!(world.held("u1").await, 2, "{held_by:?}");
        assert!(!world.is_valid(&oldest).await, "{held_by:?}: the oldest");
        for (who, jar) in [
            ("the first impersonation", &first),
            ("the second impersonation", &second),
            ("the user's first device", &user[0]),
            ("the user's second device", &user[1]),
        ] {
            assert!(world.is_valid(jar).await, "{held_by:?}: {who}");
        }
    }
}

/// Two logins that are both registered before either has ended: one of them
/// is left, whichever finishes first.
#[tokio::test]
async fn two_logins_at_once_under_a_limit_of_one_leave_one_session() {
    for held_by in HOLDERS {
        for path in LOGINS {
            let both = Arc::new(Barrier::new(2));
            let world = World::new(held_by, 1, |double| {
                double.after(move |call, _| {
                    let both = both.clone();
                    async move {
                        if call.op() == RegistryOp::Register {
                            both.wait().await;
                        }
                    }
                })
            });
            let (mut one, mut other) = (None, None);
            tokio::join!(world.open(&mut one, path), world.open(&mut other, path));

            let case = format!("{held_by:?}, {path}");
            assert_eq!(world.held("u1").await, 1, "{case}");
            let valid = [world.is_valid(&one).await, world.is_valid(&other).await];
            assert!(valid[0] != valid[1], "{case}: {valid:?}");
        }
    }
}

/// A registry in which two requests, once `armed`, list alice's sessions in
/// step: each waits for the other before every one of its lists. So both began
/// before either stood, and both stand before either ends a session.
fn listing_in_step(armed: Arc<AtomicBool>) -> impl FnOnce(RegistryDouble) -> RegistryDouble {
    let both = Arc::new(Barrier::new(2));
    move |double| {
        double.before(move |call, _| {
            let waits = armed.load(Ordering::SeqCst)
                && call.op() == RegistryOp::ActiveSessions
                && *call.user() == common::uid("u1");
            let both = both.clone();
            async move {
                if waits {
                    both.wait().await;
                }
                Step::Forward
            }
        })
    }
}

/// An impersonation begun on the administrator's session and a login of theirs
/// that finish at once: one of the two is left, and it is signed in.
#[tokio::test]
async fn a_login_beside_an_impersonation_under_a_limit_of_one_leaves_one_session() {
    for held_by in HOLDERS {
        for path in LOGINS {
            let armed = Arc::new(AtomicBool::new(false));
            let world = World::new(held_by, 1, listing_in_step(armed.clone()));
            let mut admin = world.browser("/login").await;
            let mut other = None;
            world.clock.advance_secs(1);
            armed.store(true, Ordering::SeqCst);
            let (begun, _) = tokio::join!(
                world.open(&mut admin, "/impersonate"),
                world.open(&mut other, path)
            );
            armed.store(false, Ordering::SeqCst);

            let case = format!("{held_by:?}, {path}");
            assert_eq!(begun, "impersonating", "{case}");
            assert_eq!(world.held("u1").await, 1, "{case}");
            let valid = [world.is_valid(&admin).await, world.is_valid(&other).await];
            assert!(valid[0] != valid[1], "{case}: {valid:?}");
        }
    }
}

/// Two logins of one administrator that each go on as an impersonation, and
/// finish at once: one of the two is left, and it is signed in.
#[tokio::test]
async fn two_logins_that_go_on_as_impersonations_at_once_leave_one_session() {
    for held_by in HOLDERS {
        let armed = Arc::new(AtomicBool::new(true));
        let world = World::new(held_by, 1, listing_in_step(armed.clone()));
        let (mut one, mut other) = (None, None);
        let begun = tokio::join!(
            world.open(&mut one, "/login-impersonate"),
            world.open(&mut other, "/login-impersonate")
        );
        armed.store(false, Ordering::SeqCst);

        assert_eq!((&*begun.0, &*begun.1), ("signed in", "signed in"));
        assert_eq!(world.held("u1").await, 1, "{held_by:?}");
        let valid = [world.is_valid(&one).await, world.is_valid(&other).await];
        assert!(valid[0] != valid[1], "{held_by:?}: {valid:?}");
    }
}

/// A registry that lists the sessions as the login begins and no more once it
/// stands cannot hold it to the limit: the login is ended, as not tracked.
#[tokio::test]
async fn a_registry_that_cannot_list_ends_the_login_as_not_tracked() {
    for held_by in HOLDERS {
        for path in LOGINS {
            let listed = Arc::new(AtomicUsize::new(0));
            let world = World::new(held_by, 1, |double| {
                double.before(move |call, _| {
                    let again = call.op() == RegistryOp::ActiveSessions
                        && listed.fetch_add(1, Ordering::SeqCst) > 0;
                    async move {
                        if again {
                            Step::Fail("cannot list")
                        } else {
                            Step::Forward
                        }
                    }
                })
            });
            let jar = world.browser(path).await;

            let case = format!("{held_by:?}, {path}");
            let ends = world.ends.0.lock().unwrap().clone();
            assert_eq!(ends, ["session_not_tracked"], "{case}");
            assert_eq!(world.held("u1").await, 0, "{case}");
            assert!(!world.is_valid(&jar).await, "{case}");
        }
    }
}

/// `UnknownLiveness::Accept` keeps a login whose entry the registry does not
/// confirm, and still holds it to the limit.
#[tokio::test]
async fn a_login_the_registry_does_not_confirm_is_held_to_the_limit() {
    let asked = Arc::new(AtomicUsize::new(0));
    let world = World::new(HeldBy::LayerAndService, 1, |double| {
        double.before(move |call, _| {
            let asked = asked.clone();
            async move {
                if call.op() == RegistryOp::IsValid && asked.fetch_add(1, Ordering::SeqCst) < 2 {
                    Step::Fail("no answer")
                } else {
                    Step::Forward
                }
            }
        })
    });
    let first = world.browser("/login").await;
    let second = world.browser("/login").await;
    assert_eq!(world.held("u1").await, 1);
    assert!(!world.is_valid(&first).await);
    assert!(world.is_valid(&second).await);
}

/// A login that brings the `sid` of an older one displaces that session, which
/// makes the room it needs: the device signed in before both stays.
#[tokio::test]
async fn a_login_that_displaces_another_leaves_a_device_signed_in_before_both() {
    for held_by in HOLDERS {
        let world = World::plain(held_by, 2);
        let other = world.browser("/login").await;
        let displaced = world.browser("/provider/s1").await;
        let newest = world.browser("/provider/s1").await;

        assert_eq!(world.held("u1").await, 2, "{held_by:?}");
        assert!(world.is_valid(&other).await, "{held_by:?}: the other");
        assert!(!world.is_valid(&displaced).await, "{held_by:?}: displaced");
        assert!(world.is_valid(&newest).await, "{held_by:?}: the newest");
    }
}

/// A client that goes away while its login ends the sessions over the limit
/// leaves none of them: all three from before the limit was lowered end, and
/// the login's own session, which was stored, stays the only one.
#[tokio::test]
async fn a_login_whose_client_goes_away_still_ends_the_sessions_over_the_limit() {
    for held_by in HOLDERS {
        let gate = Gate::new();
        let held = gate.clone();
        let world = Arc::new(World::new(held_by, 1, |double| {
            double.before(move |call, _| {
                let (gate, waits) = (held.clone(), call.op() == RegistryOp::InvalidateSession);
                async move {
                    if waits {
                        gate.wait().await;
                    }
                    Step::Forward
                }
            })
        }));
        for n in [71, 72, 73] {
            let key = SessionKey::of(&SessionId::new(&MockRng::new(n)));
            let (alice, now) = (common::uid("u1"), axess_core::Admission::immediate());
            world.registry.register(&alice, &key, now).await.unwrap();
        }
        let login = tokio::spawn({
            let world = Arc::clone(&world);
            async move { world.open(&mut None, "/login").await }
        });
        abort_inside(&gate, login).await;
        gate.open();
        assert!(
            eventually(|| async { world.held("u1").await == 1 }).await,
            "{held_by:?}: {}",
            world.held("u1").await
        );
    }
}

/// A process that ends between the registration of a login and the count
/// leaves the user over the limit. The next login ends every session over it,
/// not one alone.
#[tokio::test]
async fn sessions_left_over_the_limit_end_at_the_next_login() {
    for held_by in HOLDERS {
        let world = World::plain(held_by, 1);
        for seed in [1, 2] {
            let left = SessionKey::of(&SessionId::new(&MockRng::new(seed)));
            world
                .registry
                .register(
                    &common::uid("u1"),
                    &left,
                    axess_core::Admission::immediate(),
                )
                .await
                .unwrap();
        }
        assert_eq!(world.held("u1").await, 2, "{held_by:?}");

        let jar = world.browser("/provider").await;
        assert!(world.is_valid(&jar).await, "{held_by:?}");
        assert_eq!(world.held("u1").await, 1, "{held_by:?}");
    }
}

/// The line that names a session ended for the limit stands in the span of the
/// request that signed in, though the end runs on a task of its own.
#[tokio::test]
async fn an_end_for_the_limit_is_logged_in_the_span_of_the_request() {
    for held_by in HOLDERS {
        let world = World::plain(held_by, 1);
        world.browser("/login").await;
        let captured = LineCapture::install();
        let request = tracing::info_span!("request", request_id = "r-1");
        world.browser("/login").instrument(request).await;
        let lines = captured.lines();
        let line = lines
            .iter()
            .find(|line| line.contains("evicting a session"));
        let line = line.expect("the end is logged");
        assert!(
            line.contains(r#"request{request_id="r-1"}"#),
            "{held_by:?}: {line}"
        );
    }
}
