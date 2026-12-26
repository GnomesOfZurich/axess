//! What serves one request: a session layer, an authentication service and a
//! handler of its own over the shared stores, so that a call names the
//! request that made it whichever task it comes from.

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use axess_core::authn::factor::{
    FactorConfig, FactorCredential, FactorKind, LdapBindFactorConfig, PasswordConfig,
    PasswordRules, ZeroizedString,
};
use axess_core::authn::service::{Actor, AuthnService, RequestAuthnService, SignupOutcome};
use axess_core::authn::types::AuthnScope;
use axess_core::authn::{AuditContext, AuthMethod, RequestAudit};
use axess_core::blocking::KdfExecutor;
use axess_core::session::extractor::AuthSession;
use axess_core::session::store::SessionRegistryAdapter;
use axess_core::session::{SessionKey, Sessions};
use axess_core::testing::fixtures as common;
use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
use axess_core::testing::{MockRng, test_signing_key};
use axess_core::{MockLdapProvider, validation::MAX_PASSWORD_BYTES};
use axum::{Router, routing::get};

use crate::doubles::{Gated, GatedEntries, GatedRows};
use crate::ledger::{Caller, Person};
use crate::people::GatedPeople;

const PASSWORD: &str = "Sample2+";

/// A password hash of the current cost. No walk verifies a password against
/// it: the one password sent to it is refused for its length.
const UNREAD_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2FtcGxlc2FsdHNhbXBsZQ$\
                           c2FtcGxlb3V0cHV0c2FtcGxlb3V0cHV0c2FtcGxlMTI";

/// What a request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// A page that reads who is signed in.
    Read,
    /// A page that writes to the session.
    Write,
    /// The first page of a login: the name alone.
    Begin,
    /// The factor of a login begun earlier.
    Step {
        right: bool,
    },
    /// Name and password in one form.
    Form {
        right: bool,
    },
    /// Another person signs in; made before a walk only.
    Enter(Person),
    /// Ask a signed-in session for a factor; made before a walk only.
    AskStepUp,
    /// The factor of a step-up asked for earlier.
    StepUp {
        right: bool,
    },
    /// Carol's sign-up: the account asked for, which waits for the secret she
    /// is mailed.
    SignUp,
    /// The secret of the last mail, which opens her account and signs her in.
    Complete,
    /// A new session id.
    Rotate,
    Logout,
    /// An administrator ends every session of the person, from elsewhere.
    Kick(Person),
    /// The person ends the sessions of their other devices.
    CutOff,
    /// The live check, made after a walk only.
    Look,
}

impl Act {
    /// Whether the request can put a sign-in in the place of a session.
    pub fn signs_in(self) -> bool {
        matches!(
            self,
            Self::Begin
                | Self::Step { .. }
                | Self::Form { .. }
                | Self::Enter(_)
                | Self::SignUp
                | Self::Complete
        )
    }

    /// Whether the request can register a session: a step-up does, for the
    /// person who is signed in already.
    pub fn registers(self) -> bool {
        self.signs_in() || matches!(self, Self::StepUp { .. })
    }

    /// Whether the request is one of the browser's.
    pub fn by_browser(self) -> bool {
        !matches!(self, Self::Kick(_))
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Begin => "begin a login",
            Self::Step { right: true } => "factor",
            Self::Step { right: false } => "wrong factor",
            Self::Form { right: true } => "form",
            Self::Form { right: false } => "wrong form",
            Self::Enter(_) => "enter",
            Self::AskStepUp => "ask for a step-up",
            Self::StepUp { right: true } => "step-up",
            Self::StepUp { right: false } => "wrong step-up",
            Self::Rotate => "rotate",
            Self::Logout => "logout",
            Self::SignUp => "sign up",
            Self::Complete => "complete the sign-up",
            Self::Kick(_) => "kick",
            Self::CutOff => "cut-off",
            Self::Look => "look",
        }
    }
}

/// Who holds the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// The session layer and the service.
    ByBoth,
    /// The service alone.
    ByService,
}

/// How the site is built.
#[derive(Clone, Copy)]
pub struct Build {
    pub held: Held,
    pub limit: Option<NonZeroUsize>,
}

/// What the live check of a page saw: the key of the session, and whether it
/// lets the browser in.
pub type Seen = Arc<Mutex<Option<(SessionKey, bool)>>>;

type Service = Arc<RequestAuthnService<GatedPeople, MockFactorStore>>;

fn scope(person: Person) -> AuthnScope {
    AuthnScope::User {
        tenant_id: common::tid("t1"),
        user_id: person.id(),
    }
}

/// The factors of everybody: a bind at the directory, or for the form
/// that is refused a password, which only its own entry point takes.
fn factors(act: Act) -> MockFactorStore {
    let by_password = act == Act::Form { right: false };
    Person::ALL
        .into_iter()
        .fold(MockFactorStore::new(), |factors, person| {
            let (config, kind) = if by_password {
                let config = PasswordConfig {
                    hash: ZeroizedString::new(UNREAD_HASH),
                    rules: PasswordRules::default(),
                    password_id: None,
                };
                (FactorConfig::Password(config), FactorKind::Password)
            } else {
                let config = LdapBindFactorConfig { bind_dn: None };
                (FactorConfig::LdapBind(config), FactorKind::LdapBind)
            };
            let method = AuthMethod::sequential("sign-in", vec![kind], scope(person));
            factors
                .with_factor(scope(person), config)
                .with_method(&person.id(), method)
        })
}

fn directory() -> MockLdapProvider {
    Person::ALL.into_iter().fold(
        MockLdapProvider::new("uid={user},ou=people,dc=example,dc=org"),
        |directory, person| directory.with_user(person.name(), PASSWORD, vec![]),
    )
}

fn service(gated: &Gated, act: Act, build: Build) -> AuthnService<GatedPeople, MockFactorStore> {
    let clock = gated.shared.clock.clone();
    let people = MockIdentityStore::new()
        .with_clock(clock.clone())
        .with_default_tenant(common::test_tenant())
        .with_user(common::test_user("u1", "alice"))
        .with_user(common::test_user("u2", "bob"))
        .with_user(common::test_user("u3", "carol"));
    let people = GatedPeople {
        people,
        gated: gated.clone(),
    };
    let service = AuthnService::builder(people, factors(act))
        .with_clock(clock)
        .with_rng(MockRng::new(seed(gated.caller.lane, 1)))
        .with_registry(GatedEntries(gated.clone()))
        .with_kdf_executor(Arc::new(KdfExecutor::inline()))
        .with_ldap(directory())
        .allow_plaintext_factor_secrets();
    match build.limit {
        Some(limit) => service.with_max_sessions_per_user(limit).build(),
        None => service.build(),
    }
}

/// A seed for the part `part` of the request `lane`, far from every other.
fn seed(lane: usize, part: u64) -> u64 {
    let place = u64::try_from(lane).expect("a few requests") * 16 + part + 1;
    place.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (place << 17)
}

fn typed(right: bool) -> FactorCredential {
    let typed = if right { PASSWORD } else { "Sample3+" };
    FactorCredential::Password(ZeroizedString::new(typed))
}

/// Name and factor in one request.
async fn enter(service: &Service, person: Person, session: &AuthSession) {
    let begun = service.begin_login(person.name(), "default", session).await;
    if begun.is_ok() {
        let entered = service.verify_factor(&typed(true), session).await;
        drop(entered);
    }
}

/// The login part of `act`, if it has one.
async fn sign_in(service: &Service, act: Act, session: &AuthSession) {
    match act {
        Act::Begin => {
            let begun = service.begin_login("alice", "default", session).await;
            drop(begun);
        }
        Act::Step { right } | Act::StepUp { right } => {
            let verified = service.verify_factor(&typed(right), session).await;
            drop(verified);
        }
        Act::Form { right: true } => enter(service, Person::Alice, session).await,
        Act::Form { right: false } => {
            let long = "x".repeat(MAX_PASSWORD_BYTES + 1);
            let refused = service
                .login_with_password("alice", "default", &long, session)
                .await;
            drop(refused);
        }
        Act::Enter(person) => enter(service, person, session).await,
        _ => {}
    }
}

/// The two halves of a sign-up. The mail with the secret arrives at once, and
/// whoever completes the sign-up types the secret of the last one.
async fn sign_up(service: &Service, gated: &Gated, act: Act, session: &AuthSession) {
    if act == Act::SignUp {
        let carol = common::test_user("u3", "carol");
        let begun = service.begin_signup(carol, None, "default", session).await;
        if let Ok(SignupOutcome::Started(Some(mail))) = begun {
            gated.shared.ledger().secret = Some(mail.secret().to_owned());
        }
        return;
    }
    let secret = gated.shared.ledger().secret.clone();
    gated.lane.note(&secret);
    let secret = secret.expect("a sign-up was begun");
    let completed = service.complete_signup(session, &secret).await;
    drop(completed);
}

async fn serve(service: Service, gated: Gated, act: Act, seen: Seen, session: AuthSession) {
    match act {
        Act::Read => {
            session.user_id().await;
        }
        Act::Write => {
            assert!(session.set_custom("page", serde_json::json!(1)).await);
        }
        Act::AskStepUp => {
            let asked = service.begin_step_up(&session, vec![FactorKind::LdapBind]);
            asked.await.expect("a signed-in session is asked");
        }
        Act::Rotate => {
            let rotated = service.rotate_session(&session).await;
            drop(rotated);
        }
        Act::Logout => {
            let out = service.logout(&session).await;
            drop(out);
        }
        Act::Kick(person) => {
            let person = person.id();
            let kicked = service.invalidate_user_sessions(&person, Actor::System);
            drop(kicked.await);
        }
        Act::CutOff => {
            if session.user_id().await == Some(Person::Alice.id())
                && session.is_authenticated().await
            {
                let keep = session.registered_key().await;
                let alice = Person::Alice.id();
                let cut = service.invalidate_other_sessions(&alice, &keep, Actor::System);
                drop(cut.await);
            }
        }
        Act::Look => {
            // After a walk every store answers, so the check is made.
            let live = service
                .session_validator()
                .enforce(&session)
                .await
                .expect("the stores answer after the walk");
            let key = session.registered_key().await;
            *seen.lock().expect("one page looks") = Some((key, live));
        }
        Act::Begin | Act::Step { .. } | Act::Form { .. } | Act::Enter(_) | Act::StepUp { .. } => {
            let signed_in = sign_in(&service, act, &session);
            gated.lane.unless_given_up(signed_in).await;
        }
        Act::SignUp | Act::Complete => {
            let signed_up = sign_up(&service, &gated, act, &session);
            gated.lane.unless_given_up(signed_up).await;
        }
    }
}

/// The site as `gated` serves `act`.
pub fn site(gated: &Gated, act: Act, build: Build, seen: &Seen) -> Router {
    let service = service(gated, act, build);
    let sink = service.session_end_audit();
    let rows = GatedRows(gated.clone());
    let key = test_signing_key(51);
    let clock = gated.shared.clock.clone();
    let sessions = match build.held {
        Held::ByBoth => {
            let entries = SessionRegistryAdapter(GatedEntries(gated.clone()));
            Sessions::new(rows, key, Arc::new(entries), sink).with_clock(clock)
        }
        Held::ByService => Sessions::without_registry_insecure(rows, key, sink).with_clock(clock),
    };
    let sessions = sessions
        .with_rng(MockRng::new(seed(gated.caller.lane, 2)))
        .with_secure(false);
    let audit = RequestAudit::for_test(AuditContext::default());
    let service: Service = Arc::new(service.with_audit_context(audit));
    let (gated, seen) = (gated.clone(), seen.clone());
    let page = move |session: AuthSession| serve(service, gated, act, seen, session);
    common::serve_session_only(Router::new().route("/", get(page)), sessions)
}

/// Who calls as the request `lane` that asks for `act`.
pub fn caller(lane: usize, act: Act, build: Build) -> Caller {
    Caller {
        lane,
        signs_in: act.signs_in(),
        signs_out: act == Act::Logout,
        steps_up: matches!(act, Act::StepUp { .. }),
        layer_asks: build.held == Held::ByBoth,
    }
}
