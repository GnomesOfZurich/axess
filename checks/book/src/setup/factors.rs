//! What the blocks of the factor chapters leave out: the tenant `acme` with
//! one account, the code an authenticator app shows, a breach corpus on
//! loopback and, in [`passkey`], an authenticator that holds passkeys.

use std::error::Error;

use axess::authn::{
    AuditContext, AuthMethod, AuthnScope, AuthnService, AuthnServiceBuilder, EntityState,
    FactorConfig, FactorCredential, FactorKind, FactorOutcome, FactorStore, IdentityAdmin,
    PasswordConfig, PasswordRules, RequestAudit, RequestAuthnService, TotpConfig, User, UserId,
    ZeroizedString, generate_password_hash, range_prefix,
};
use axess::testing::{MockClock, tenant, user};
use axess::{AuthSession, Clock, InMemoryBackend, SecureRng, SystemRng};
use axum::extract::Path;
use axum::{Router, routing::get};

pub mod passkey;

/// The service of the application.
pub type Authn = AuthnService<InMemoryBackend, InMemoryBackend>;

/// What a handler of a block answers.
pub type Answer<T> = Result<T, Box<dyn Error>>;

/// The service of one request.
pub type RequestAuthn = RequestAuthnService<InMemoryBackend, InMemoryBackend>;

/// Alice's password.
pub const PASSWORD: &str = "Sample2+Sample";

/// The secret of alice's TOTP factor once [`Acme::enrol_totp`] stored it.
pub const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// The tenant `acme`, in memory, on a clock that stands still. Its one
/// account is `alice`, whom the tenant's method signs in by [`PASSWORD`].
pub struct Acme {
    /// The clock of the store and of [`Acme::service`].
    pub clock: MockClock,
    /// The identity and factor store.
    pub store: InMemoryBackend,
    /// The account.
    pub alice: User,
}

impl Acme {
    /// The tenant with its account.
    pub async fn new() -> Answer<Self> {
        let clock = MockClock::at_reference();
        let store = InMemoryBackend::new()
            .with_clock(clock.clone())
            .with_default_tenant("acme", "Acme Inc.");
        let alice = User::new(
            user("alice").to_string(),
            tenant("acme").to_string(),
            "alice",
            "Alice",
            EntityState::Active,
            UserId::system(),
            clock.now(),
        )?;
        store.create_user(alice.clone()).await?;
        let password = PasswordConfig {
            hash: ZeroizedString::new(generate_password_hash(PASSWORD)),
            rules: PasswordRules::default(),
            password_id: None,
        };
        let of_tenant = AuthnScope::Tenant(alice.tenant_id);
        let method =
            AuthMethod::sequential("default", vec![FactorKind::Password], of_tenant.clone());
        store.save_method(&of_tenant, method).await?;
        let acme = Self {
            clock,
            store,
            alice,
        };
        acme.store
            .save_factor(&acme.scope(), FactorConfig::Password(password))
            .await?;
        Ok(acme)
    }

    /// Alice's own scope.
    pub fn scope(&self) -> AuthnScope {
        AuthnScope::User {
            tenant_id: self.alice.tenant_id,
            user_id: self.alice.id,
        }
    }

    /// A service over the store, on its clock, that keeps a TOTP secret in
    /// plain text.
    pub fn service(&self) -> AuthnServiceBuilder<InMemoryBackend, InMemoryBackend> {
        AuthnService::builder_from_backend(self.store.clone())
            .with_clock(self.clock.clone())
            .allow_plaintext_factor_secrets()
    }

    /// Stores [`TOTP_SECRET`] for alice in plain text and answers the code
    /// her app shows now.
    pub async fn enrol_totp(&self) -> Answer<FactorCredential> {
        let totp = TotpConfig {
            secret: ZeroizedString::new(TOTP_SECRET).into(),
            ..TotpConfig::default()
        };
        self.store
            .save_factor(&self.scope(), FactorConfig::Totp(totp))
            .await?;
        Ok(FactorCredential::OtpCode(
            app_code(TOTP_SECRET, &self.clock)?.into(),
        ))
    }

    /// Gives alice `method`, whose second step has TOTP as its first choice,
    /// signs her in by [`PASSWORD`] and answers what the service says to
    /// `second`, the credential after it.
    pub async fn sign_in(
        &self,
        method: AuthMethod,
        second: &FactorCredential,
        session: &AuthSession,
    ) -> Answer<FactorOutcome> {
        self.store.save_method(&self.scope(), method).await?;
        let authn = request(&self.service().build());
        authn.begin_login("alice", "acme", session).await?;
        let password = FactorCredential::Password(PASSWORD.into());
        let asked = authn.verify_factor(&password, session).await?;
        let FactorOutcome::FactorRequired(FactorKind::Totp) = asked else {
            return Err(format!("the password was answered with {asked:?}").into());
        };
        Ok(authn.verify_factor(second, session).await?)
    }
}

/// `authn` for one request, as `with_audit_context` makes it in a handler.
pub fn request(authn: &Authn) -> RequestAuthn {
    authn.with_audit_context(RequestAudit::for_test(AuditContext::default()))
}

/// A key as an application generates it once and keeps in its secret store.
pub fn random_key() -> [u8; 32] {
    let mut key = [0; 32];
    SystemRng.fill_bytes(&mut key);
    key
}

/// The six digits an authenticator app that holds `secret` shows at the time
/// of `clock` (RFC 6238 with SHA-1 and thirty seconds).
pub fn app_code(secret: &str, clock: &impl Clock) -> Answer<String> {
    use hmac::{Hmac, KeyInit as _, Mac as _};

    let key = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, secret)
        .ok_or("the secret is not base32")?;
    let step = u64::try_from(clock.now().unix_seconds())? / 30;
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&key)?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let at = usize::from(digest[19] & 0x0f);
    let word = u32::from_be_bytes(digest[at..at + 4].try_into()?) & 0x7fff_ffff;
    Ok(format!("{:06}", word % 1_000_000))
}

/// Serves a range endpoint on loopback until the process ends and answers
/// its base URL. The corpus holds `known`; the answer to the range of
/// `padded` is padding, a row for it with the count zero.
pub async fn breach_corpus(known: &'static str, padded: &'static str) -> std::io::Result<String> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let range = move |Path(asked): Path<String>| async move {
        [(known, 42), (padded, 0)]
            .into_iter()
            .map(|(password, count)| (range_prefix(password), count))
            .filter(|((prefix, _), _)| *prefix == asked)
            .map(|((_, suffix), count)| format!("{suffix}:{count}\r\n"))
            .collect::<String>()
    };
    let routes = Router::new().route("/range/{prefix}", get(range));
    tokio::spawn(async move { axum::serve(listener, routes).await });
    Ok(base)
}

/// Holds the `BreachedPasswordCheck` a chapter lists to the library's, whole:
/// a check of either trait is one of the other through the one method.
#[macro_export]
macro_rules! same_breached_password_check {
    ($listed:ident) => {
        struct Held<C>(C);
        impl<C: axess::BreachedPasswordCheck> $listed for C {
            fn is_breached<'a>(
                &'a self,
                password: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<bool, BreachCheckError>> + Send + 'a>> {
                <C as axess::BreachedPasswordCheck>::is_breached(self, password)
            }
        }
        impl<C: $listed> axess::BreachedPasswordCheck for Held<C> {
            fn is_breached<'a>(
                &'a self,
                password: &'a str,
            ) -> Pin<Box<dyn Future<Output = Result<bool, BreachCheckError>> + Send + 'a>> {
                <C as $listed>::is_breached(&self.0, password)
            }
        }
    };
}
