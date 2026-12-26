//! What the blocks of the authorization chapters leave out: the policies of
//! `checks/book/policies` with the provider of their documents, and a site
//! alice comes to by one factor, by two or by none.

use std::collections::{HashMap, HashSet};
use std::pin::Pin;
use std::sync::Arc;

use axess::authn::{AuthMethod, FactorCredential, FactorKind, FactorOutcome, FactorStore};
use axess::authz::{
    AuthzEntityProvider, AuthzError, AuthzRefusal, AuthzStore, AuthzUndecided, PolicyStore,
    ProviderError, RequestEntityProvider, make_entity_uid,
};
use axess::testing::{tenant, test_edge, test_signing_key, user};
use axess::{
    AuthSession, AuthStack, MemorySessionRegistry, MemorySessionStore, ReadOnlySession,
    SessionOnly, SessionPrincipals, Stacked,
};
use axum::Router;
use axum::body::Body;
use axum::extract::Path;
use axum::http::{Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use cedar_policy::{Entities, Entity, EntityUid, RestrictedExpression, Schema};

use super::factors::{Acme, Answer, Authn, PASSWORD, request};
use super::sessions::{Browser, PROXY};

/// The policies: an owner does everything, a viewer reads, and nobody
/// deletes without a second factor.
pub const POLICIES: &str = include_str!("../../policies/app.cedar");

/// Their schema.
pub const SCHEMA: &str = include_str!("../../policies/app.cedarschema.json");

/// The documents of the tenant `acme`: `alice` owns each, `bob` holds the
/// role `viewer`, and nobody else is related to them.
#[derive(Clone, Copy)]
pub struct Documents;

/// The policies as the policy store loads them.
pub fn policies() -> Result<Arc<PolicyStore>, AuthzError> {
    Ok(Arc::new(PolicyStore::from_text(POLICIES, SCHEMA)?))
}

/// The store that decides by the policies on [`Documents`].
pub fn documents() -> Result<Arc<AuthzStore<Documents>>, AuthzError> {
    let store = AuthzStore::try_new(policies()?, Arc::new(Documents), "MyApp")?;
    Ok(Arc::new(store))
}

impl Documents {
    /// The document, its owner, the principal and the principal's role.
    fn graph(self, principal: &EntityUid, document: &EntityUid) -> Result<Entities, AuthzError> {
        let build = |e: &dyn std::fmt::Display| AuthzError::EntityBuild(e.to_string());
        let owner = make_entity_uid("MyApp", "User", &user("alice").to_string())?;
        let viewer = make_entity_uid("MyApp", "Role", "viewer")?;
        let is_viewer = principal.id().unescaped() == user("bob").to_string();
        let roles = is_viewer.then(|| viewer.clone()).into_iter().collect();
        let owned = HashMap::from([(
            "owner".to_owned(),
            RestrictedExpression::new_entity_uid(owner),
        )]);
        let entities = [
            Entity::new(principal.clone(), HashMap::new(), roles).map_err(|e| build(&e))?,
            Entity::new(document.clone(), owned, HashSet::new()).map_err(|e| build(&e))?,
            Entity::with_uid(viewer),
        ];
        Entities::from_entities(entities, None).map_err(|e| build(&e))
    }
}

impl AuthzEntityProvider for Documents {
    type ResourceId = String;

    async fn entities_for(
        &self,
        principal: &EntityUid,
        id: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        self.resource_uid(id)
            .and_then(|document| self.graph(principal, &document))
            .map_err(ProviderError::undecided)
    }

    async fn entities_for_tenant(
        &self,
        principal: &EntityUid,
        asked: Option<&str>,
        id: &String,
        action: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        if asked.is_some_and(|asked| asked != tenant("acme").to_string()) {
            return Err(ProviderError::deny("another tenant's documents"));
        }
        AuthzEntityProvider::entities_for(self, principal, id, action).await
    }

    fn resource_uid(&self, id: &String) -> Result<EntityUid, AuthzError> {
        make_entity_uid("MyApp", "Document", id)
    }

    fn validate_schema(&self, schema: &Schema) -> Result<(), AuthzError> {
        let samples = self.graph(
            &make_entity_uid("MyApp", "User", "sample")?,
            &make_entity_uid("MyApp", "Document", "sample")?,
        )?;
        axess::authz::validate_sample_entities(samples, schema)
    }
}

impl RequestEntityProvider for Documents {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        principal: &'a EntityUid,
        document: &'a EntityUid,
        _: &'a EntityUid,
    ) -> Pin<Box<dyn Future<Output = Result<Entities, ProviderError>> + Send + 'a>> {
        Box::pin(async move {
            self.graph(principal, document)
                .map_err(ProviderError::undecided)
        })
    }
}

/// What a handler answers when it does not answer: 401 for a request nobody
/// signed in, 403 for a denial, 503 for what could not be checked and 500 for
/// a fault of the application.
#[derive(Debug)]
pub enum AppError {
    /// The check let nothing through: a denial, or no answer.
    Refused(AuthzRefusal),
    /// No check was begun.
    NotAsked(AuthzError),
}

impl From<AuthzRefusal> for AppError {
    fn from(refused: AuthzRefusal) -> Self {
        Self::Refused(refused)
    }
}

impl From<AuthzUndecided> for AppError {
    fn from(undecided: AuthzUndecided) -> Self {
        Self::Refused(undecided.into())
    }
}

impl From<AuthzError> for AppError {
    fn from(error: AuthzError) -> Self {
        Self::NotAsked(error)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::Refused(refused) => refused.into_response(),
            Self::NotAsked(AuthzError::NoPrincipal) => StatusCode::UNAUTHORIZED.into_response(),
            Self::NotAsked(AuthzError::SessionUnverified(session)) => session.into_response(),
            Self::NotAsked(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}

/// How alice of [`Acme`] comes to a [`Site`].
#[derive(Clone, Copy)]
pub enum Alice {
    /// Not signed in.
    Unknown,
    /// Signed in by her password alone.
    ByPassword,
    /// Signed in by her password and a TOTP code.
    ByTwoFactors,
}

/// An application served for a test, with a route that signs alice in.
pub struct Site(Router);

/// Serves `routes` over `state` beside the login of [`Site`].
pub async fn site<S: Clone + Send + Sync + 'static>(
    state: S,
    routes: Router<Stacked<SessionOnly, S>>,
) -> Answer<Site> {
    let acme = Arc::new(Acme::new().await?);
    let authn = service_of(&acme);
    site_of(&acme, &authn, state, routes)
}

/// The service of `acme`, with a session registry.
pub fn service_of(acme: &Acme) -> Arc<Authn> {
    let registry = MemorySessionRegistry::new().with_clock(Arc::new(acme.clock.clone()));
    Arc::new(acme.service().with_registry(registry).build())
}

/// [`site`] for the people of `acme`, over the sessions of `authn`.
pub fn site_of<S: Clone + Send + Sync + 'static>(
    acme: &Arc<Acme>,
    authn: &Arc<Authn>,
    state: S,
    routes: Router<Stacked<SessionOnly, S>>,
) -> Answer<Site> {
    let sign_in = {
        let (acme, authn) = (acme.clone(), authn.clone());
        async move |Path(steps): Path<String>, session: AuthSession| {
            sign_in(&acme, &authn, &steps, &session)
                .await
                .is_ok_and(|outcome| matches!(outcome, FactorOutcome::Authenticated))
                .to_string()
        }
    };
    let store = MemorySessionStore::new().with_clock(Arc::new(acme.clock.clone()));
    let sessions = authn.sessions(store, test_signing_key(42))?;
    let stack = AuthStack::new(state, test_edge());
    let routes = stack
        .session_without_csrf(routes.route("/sign-in/{steps}", get(sign_in)))
        .sessions(sessions, SessionPrincipals::session())?;
    Ok(Site(stack.edge(routes).serve().into_test_router(PROXY)))
}

/// Signs alice in by her password and, where `steps` is `both`, by the code
/// her app shows.
async fn sign_in(
    acme: &Acme,
    authn: &Authn,
    steps: &str,
    session: &AuthSession,
) -> Answer<FactorOutcome> {
    let authn = request(authn);
    if steps != "both" {
        let login = authn.login_with_password("alice", "acme", PASSWORD, session);
        return Ok(login.await?);
    }
    let code = acme.enrol_totp().await?;
    let factors = vec![FactorKind::Password, FactorKind::Totp];
    let method = AuthMethod::sequential("both", factors, acme.scope());
    acme.store.save_method(&acme.scope(), method).await?;
    authn.begin_login("alice", "acme", session).await?;
    let password = FactorCredential::Password(PASSWORD.into());
    authn.verify_factor(&password, session).await?;
    Ok(authn.verify_factor(&code, session).await?)
}

impl Site {
    /// The status alice gets for `method` on `path`.
    pub async fn status(&self, alice: Alice, method: Method, path: &str) -> Answer<u16> {
        let mut browser = Browser::new(self.0.clone());
        let login = match alice {
            Alice::Unknown => None,
            Alice::ByPassword => Some("/sign-in/password"),
            Alice::ByTwoFactors => Some("/sign-in/both"),
        };
        if let Some(login) = login
            && browser.get(login).await? != "true"
        {
            return Err("alice was not signed in".into());
        }
        let asked = Request::builder().method(method).uri(path);
        let answer = browser.send(asked.body(Body::empty())?).await?;
        Ok(answer.status().as_u16())
    }

    /// The status alice gets for `DELETE path`.
    pub async fn delete(&self, alice: Alice, path: &str) -> Answer<u16> {
        self.status(alice, Method::DELETE, path).await
    }
}

/// Holds the entity provider trait a chapter lists to the library's, in both
/// directions: a provider of either trait is one of the other through the
/// same four methods and one type.
#[macro_export]
macro_rules! same_entity_provider {
    ($listed:ident) => {
        const _: () = {
            struct OfLibrary<P>(P);
            struct OfListing<P>(P);
            impl<P: ::axess::authz::AuthzEntityProvider> $listed for OfLibrary<P> {
                $crate::same_entity_provider!(@through ::axess::authz::AuthzEntityProvider);
            }
            impl<P: $listed> ::axess::authz::AuthzEntityProvider for OfListing<P> {
                $crate::same_entity_provider!(@through $listed);
            }
        };
    };
    (@through $inner:path) => {
        type ResourceId = <P as $inner>::ResourceId;

        fn entities_for(
            &self,
            principal: &::cedar_policy::EntityUid,
            resource_id: &Self::ResourceId,
            action: &::cedar_policy::EntityUid,
        ) -> impl Future<Output = Result<::cedar_policy::Entities, ::axess::authz::ProviderError>> + Send {
            <P as $inner>::entities_for(&self.0, principal, resource_id, action)
        }

        fn entities_for_tenant(
            &self,
            principal: &::cedar_policy::EntityUid,
            tenant: Option<&str>,
            resource_id: &Self::ResourceId,
            action: &::cedar_policy::EntityUid,
        ) -> impl Future<Output = Result<::cedar_policy::Entities, ::axess::authz::ProviderError>> + Send {
            <P as $inner>::entities_for_tenant(&self.0, principal, tenant, resource_id, action)
        }

        fn resource_uid(
            &self,
            id: &Self::ResourceId,
        ) -> Result<::cedar_policy::EntityUid, ::axess::authz::AuthzError> {
            <P as $inner>::resource_uid(&self.0, id)
        }

        fn validate_schema(
            &self,
            schema: &::cedar_policy::Schema,
        ) -> Result<(), ::axess::authz::AuthzError> {
            <P as $inner>::validate_schema(&self.0, schema)
        }
    };
}
