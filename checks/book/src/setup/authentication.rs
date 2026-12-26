//! What the chapters under `docs/authentication/` leave out: the tenant
//! `acme` with its service, a person who signs up and one who signs in with
//! two factors, and an issuer of workload tokens.

use std::error::Error;
use std::sync::Arc;

use axess::authn::{
    AuditContext, AuthMethod, AuthnScope, AuthnService, EntityState, FactorConfig, FactorKind,
    FactorOutcome, FactorStep, FactorStore, RequestAudit, RequestAuthnService, SignupOutcome,
    TenantId, TotpConfig, User, UserId, ZeroizedString,
};
use axess::jwt::verifier::JwtVerifier;
use axess::local_idp::{LocalIdpFixture, MintClaims};
use axess::principal::TrustDomain;
use axess::testing::{MockClock, Shift, test_session};
use axess::{Clock, InMemoryBackend, SignedDuration, SystemRng};

/// The password of every person of [`Acme`].
pub const PASSWORD: &str = "Sample2+Sample";

/// The secret of alice's TOTP factor, the one of RFC 6238's test vectors.
const TOTP_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// The TOTP code alice's authenticator shows while [`Acme::clock`] stands
/// where it starts.
pub const TOTP_CODE: &str = "745690";

/// The tenant `acme`, in memory, on a clock that stands still.
pub struct Acme {
    /// The clock the service and the store read.
    pub clock: MockClock,
    /// The identity and factor store.
    pub store: InMemoryBackend,
    /// The service, as an application keeps it in its state.
    pub authn: AuthnService<InMemoryBackend, InMemoryBackend>,
    /// The tenant.
    pub tenant_id: TenantId,
}

/// The tenant `acme` with nobody in it.
pub fn acme() -> Acme {
    let clock = MockClock::at_reference();
    let store = InMemoryBackend::new()
        .with_clock(clock.clone())
        .with_default_tenant("acme", "Acme Inc.");
    let authn = AuthnService::builder_from_backend(store.clone())
        .with_clock(clock.clone())
        .allow_plaintext_factor_secrets()
        .build();
    Acme {
        clock,
        store,
        authn,
        tenant_id: axess::testing::tenant("acme"),
    }
}

/// [`acme`] with alice, who signs in with [`PASSWORD`] and then a TOTP code
/// ([`TOTP_CODE`]) or a passkey.
pub async fn acme_with_alice() -> Result<Acme, Box<dyn Error>> {
    let acme = acme();
    let scope = AuthnScope::User {
        tenant_id: acme.tenant_id,
        user_id: acme.sign_up("alice").await?,
    };
    let totp = TotpConfig {
        secret: ZeroizedString::new(TOTP_SECRET).into(),
        ..TotpConfig::default()
    };
    acme.store
        .save_factor(&scope, FactorConfig::Totp(totp))
        .await?;
    let method = AuthMethod {
        name: "password-then-choice".into(),
        steps: vec![
            FactorStep::Required(FactorKind::Password),
            FactorStep::AnyOf(vec![FactorKind::Totp, FactorKind::Fido2]),
        ],
        scope: scope.clone(),
    };
    acme.store.save_method(&scope, method).await?;
    Ok(acme)
}

impl Acme {
    /// The service of one request.
    pub fn request(&self) -> RequestAuthnService<InMemoryBackend, InMemoryBackend> {
        self.authn
            .with_audit_context(RequestAudit::for_test(AuditContext::default()))
    }

    /// Signs `identifier` up with [`PASSWORD`], to the end: the account is
    /// active and has its password, and no method.
    pub async fn sign_up(&self, identifier: &str) -> Result<UserId, Box<dyn Error>> {
        let user = User::new(
            UserId::new(&SystemRng).to_string(),
            self.tenant_id.to_string(),
            identifier,
            identifier,
            EntityState::Candidate,
            UserId::system(),
            self.clock.now(),
        )?;
        let (user_id, session, service) = (user.id, test_session(), self.request());
        let begun = service
            .begin_signup(user, Some(PASSWORD), "acme", &session)
            .await?;
        let SignupOutcome::Started(Some(verification)) = begun else {
            return Err("the signup did not begin".into());
        };
        service
            .complete_signup(&session, verification.secret())
            .await?;
        Ok(user_id)
    }

    /// Whether `identifier` signs in with [`PASSWORD`] alone.
    pub async fn signs_in(&self, identifier: &str) -> Result<bool, Box<dyn Error>> {
        let outcome = self
            .request()
            .login_with_password(identifier, "acme", PASSWORD, &test_session())
            .await?;
        Ok(matches!(outcome, FactorOutcome::Authenticated))
    }
}

/// An issuer of JWT-SVIDs for the trust domain `prod.example.com`, and what
/// a resolver checks its tokens by.
pub struct SvidIssuer {
    /// The verifier that holds the issuer's keys.
    pub verifier: Arc<JwtVerifier>,
    /// The trust domain of the issuer's workloads.
    pub trust_domain: TrustDomain,
    /// The tenant registered under a SPIFFE tenant slug.
    pub lookup: fn(&str) -> Option<TenantId>,
    /// The token of the service `billing` of tenant `acme`.
    pub token: String,
}

/// The tenant registered under `slug`: `acme` alone.
fn registered(slug: &str) -> Option<TenantId> {
    (slug == "acme").then(|| axess::testing::tenant("acme"))
}

/// A [`SvidIssuer`] with a key of its own.
pub fn svid_issuer() -> Result<SvidIssuer, Box<dyn Error>> {
    let (issuer, audience) = ("https://spire.prod.example.com", "https://api.example.com");
    let clock = MockClock::at_reference();
    let idp = LocalIdpFixture::new(issuer).with_clock(clock.clone());
    let claims = MintClaims::new(
        "spiffe://prod.example.com/billing/acme",
        clock.now().plus(SignedDuration::minutes(5)),
    )
    .with_audience(audience)
    .with_issued_at(clock.now())
    .with_custom_claim("tid", axess::testing::tenant("acme").to_string());
    let verifier = JwtVerifier::new(idp.jwks_handle())
        .with_issuer(issuer)
        .with_audience(audience)
        .with_clock(Arc::new(clock));
    Ok(SvidIssuer {
        verifier: Arc::new(verifier),
        trust_domain: TrustDomain::new("prod.example.com")?,
        lookup: registered,
        token: idp.mint(&claims),
    })
}
