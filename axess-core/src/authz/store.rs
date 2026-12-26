//! Cedar policy store and the `PolicyEvaluator` trait.
//!
//! [`PolicyStore`] compiles and holds a Cedar policy set + schema at startup.
//! It implements [`PolicyEvaluator`], which is the injectable trait used by
//! [`AuthzSession`][super::session::AuthzSession]: swap it for
#![cfg_attr(
    feature = "testing",
    doc = "[`MockPolicyEvaluator`][crate::testing::mock_policy::MockPolicyEvaluator]"
)]
#![cfg_attr(not(feature = "testing"), doc = "`MockPolicyEvaluator`")]
//! in tests to evaluate authz flows without any Cedar policy files.

use arc_swap::ArcSwapOption;
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityTypeName, EntityUid, ParseErrors, PolicySet,
    Request, Schema, ValidationMode, Validator,
};
use miette::Diagnostic;
use std::borrow::Cow;
use std::collections::HashSet;

use super::error::AuthzError;
use by_action::PoliciesByAction;

// ── validate_policies ────────────────────────────────────────────────────────

/// Cross-check a Cedar policy set against a schema using Cedar's strict
/// validator.
///
/// Runs [`cedar_policy::Validator`] in [`ValidationMode::Strict`]: rejects
/// policies that reference undeclared entity types, undeclared actions,
/// wrong attribute types, or scope-variable misuse. Separate from
/// parse-time syntax checking ([`AuthzError::PolicyParse`],
/// [`AuthzError::SchemaParse`]); both are required.
///
/// Extracted as a free function so it is callable both at startup (from
/// [`PolicyStore::from_text`]) **and** at policy reload time
/// ([`AuthzStore::reload_policies`][super::session::AuthzStore::reload_policies]),
/// where the invariant is **validate-before-swap**: never leave the
/// authorizer holding a policy set that fails validation.
///
/// All validation errors are collected and joined into a single
/// [`AuthzError::PolicyValidation`] payload so operators see every
/// mismatch, not just the first.
pub fn validate_policies(policies: &PolicySet, schema: &Schema) -> Result<(), AuthzError> {
    let validator = Validator::new(schema.clone());
    let result = validator.validate(policies, ValidationMode::Strict);
    if result.validation_passed() {
        return Ok(());
    }
    let errors: Vec<String> = result.validation_errors().map(|e| e.to_string()).collect();
    Err(AuthzError::PolicyValidation(errors.join("; ")))
}

/// Cedar's parse errors of `text`, one after the other, each as the line and
/// column where it starts and Cedar's message.
///
/// The errors' `Debug` form would copy the text into the error and so into a
/// refused reload's warning: the error of a policy nested past the depth
/// limit spans the whole policy, and a syntax error holds the whole set.
fn describe_parse_errors(errors: &ParseErrors, text: &str) -> String {
    errors
        .iter()
        .map(|error| {
            let start = error
                .labels()
                .and_then(|mut labels| labels.next())
                .and_then(|label| line_and_column(text, label.offset()));
            match start {
                Some((line, column)) => format!("line {line}, column {column}: {error}"),
                None => error.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The line and column, both counted from 1 and the column in characters,
/// of byte `offset` of `text`, or `None` when no character starts there.
fn line_and_column(text: &str, offset: usize) -> Option<(usize, usize)> {
    let before = text.get(..offset)?;
    let line_start = before.rfind('\n').map_or(0, |at| at + 1);
    let column = before.get(line_start..)?.chars().count() + 1;
    Some((before.matches('\n').count() + 1, column))
}

/// The digest of a policy set: the SHA-256 (lowercase hex) of the policy
/// text and the schema JSON, each preceded by its byte length so that moving
/// a byte from one to the other changes the digest.
///
/// It names what is in force: [`PolicyStore::digest`] returns it for a store
/// built from the same two strings, a reload reports it, and instances compare
/// it to decide whether a re-read changed anything.
pub fn policy_set_digest(policy_text: &str, schema_json: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"axess-policy-set-v1");
    for part in [policy_text, schema_json] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

// ── AuthzDecision ─────────────────────────────────────────────────────────────

/// The outcome of a Cedar policy evaluation.
///
/// Cedar uses three-valued logic internally: `Allow`, `Deny`, and no applicable
/// policy. When no policy applies, Axess maps the result to `Deny` (deny by
/// default), so this enum has two variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthzDecision {
    /// At least one Cedar `permit` policy matched and no `forbid` policy applied.
    Allow,
    /// No `permit` policy matched, a `forbid` policy applied, or the request
    /// could not be evaluated: it failed schema validation, or any policy
    /// errored. Fail-closed default.
    Deny,
}

// ── PolicyEvaluator ───────────────────────────────────────────────────────────

/// Abstraction over Cedar policy evaluation.
///
/// The production implementation is [`PolicyStore`].
/// Tests use
#[cfg_attr(
    feature = "testing",
    doc = "[`MockPolicyEvaluator`][crate::testing::mock_policy::MockPolicyEvaluator]"
)]
#[cfg_attr(not(feature = "testing"), doc = "`MockPolicyEvaluator`")]
/// to control decisions without loading policy files.
pub trait PolicyEvaluator: Send + Sync {
    /// Evaluate whether `principal` may perform `action` on `resource`.
    ///
    /// `entities` must contain all entities referenced by the policy (principal,
    /// resource, roles, tenant, etc.). Always returns [`AuthzDecision::Deny`] on
    /// any evaluation error: fail-closed is the only correct default.
    fn is_authorized(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> AuthzDecision;

    /// Whether the policy set this evaluator decides with now reads the
    /// request `context`: for a [`PolicyStore`], what
    /// [`PolicyStore::mentions_context`] answers, a reload included.
    ///
    /// [`AuthzStore`](super::session::AuthzStore) asks it before it decides
    /// for a session that was begun without a context, and refuses when the
    /// answer is `true`: on an empty context a `forbid` that guards an
    /// optional attribute with `context has ..` stops applying and the
    /// `permit` beside it allows.
    ///
    /// Required, with no default. A default of `false` would let an
    /// evaluator of your own that does read `context` be decided on an empty
    /// one without a word, and a default of `true` would refuse every
    /// session without a context for an evaluator that reads none. Only the
    /// evaluator knows, so it says: `false` when no request's decision can
    /// depend on the context it is given, `true` otherwise and whenever it
    /// cannot tell.
    fn mentions_context(&self) -> bool;

    /// The Cedar schema this evaluator decides with now, if it has one. Used
    /// to validate entity providers via
    /// [`AuthzEntityProvider::validate_schema`][super::provider::AuthzEntityProvider::validate_schema].
    ///
    /// Returned by value: an evaluator that is reloaded in place, as a
    /// [`PolicyStore`] is, may replace its set while a borrow lives, so the
    /// schema is the one in force at the moment of the call.
    fn schema(&self) -> Option<Schema> {
        None
    }

    /// The digest of the policy set this evaluator holds, when it has one
    /// (see [`policy_set_digest`]). An evaluator that is not built from
    /// policy text, such as a mock, answers `None`.
    fn digest(&self) -> Option<String> {
        None
    }

    /// The [`PolicyStore`] this evaluator is, when it is one.
    ///
    /// [`AuthzStore::reload_policies`](super::session::AuthzStore::reload_policies)
    /// asks the evaluator it was built with. A `PolicyStore` takes the new
    /// set in place, so a gate holding the same `Arc<PolicyStore>` decides
    /// on the reloaded set with no rewiring. The store refuses a set that
    /// reads `context` while a gates handle without a context provider
    /// holds it. An evaluator that is not a `PolicyStore` has nothing
    /// shared to update, and the reload replaces it instead. A
    /// wrapper of a `PolicyStore` is such an evaluator: the reload puts the
    /// new store in its place, and the store it wraps keeps its set, the
    /// gates over it included. An `AuthzStore` that should reload those
    /// gates is built over the `Arc<PolicyStore>` they hold.
    ///
    /// The argument is a type only axess can name, so code outside axess can
    /// neither call this method nor override it: a store's set changes by a
    /// reload alone. The default answers `None`.
    fn as_policy_store(&self, _: sealed::Token) -> Option<&PolicyStore> {
        None
    }

    /// The step-up that would turn this denied request into an allow, when
    /// one would: the question a gate asks after a deny, to answer
    /// `step_up_required` instead of a plain denial (see
    /// [`AuthzRefusal`](super::assurance::AuthzRefusal)).
    ///
    /// [`PolicyStore`] re-evaluates the request once per step-up its
    /// policies' `@step_up` annotations name, weakest first, with the
    /// context's `assurance` attribute replaced by the request's own plus
    /// the best proof that step-up can yield, and answers the first that
    /// permits. The re-evaluations emit no decision event. The default
    /// answers `None`: an evaluator that is not a `PolicyStore` names no
    /// step-up.
    fn step_up_for(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> Option<crate::authn::assurance::StepUp> {
        let _ = (entities, principal, action, resource, context);
        None
    }
}

// ── PolicyStore ───────────────────────────────────────────────────────────────

/// Compiled Cedar policy set + schema + authorizer.
///
/// Construct once at startup and wrap in `Arc` for sharing across requests.
///
/// A store is replaced as a whole, never edited: a reload through
/// [`AuthzStore::reload_policies`](super::session::AuthzStore::reload_policies)
/// builds a new store and points this one at it, so a decision on this
/// object, from the `require_authz!` gate or from the `AuthzStore`, uses the
/// newest set with one atomic load and no lock. [`digest`](Self::digest),
/// [`schema`](Self::schema) and [`mentions_context`](Self::mentions_context)
/// follow a reload; [`original_digest`](Self::original_digest) and
/// [`original_schema`](Self::original_schema) name the text it was built from.
/// The namespace is intentionally NOT stored here; it lives on
/// [`AuthzStore`][super::session::AuthzStore] so that entity UID construction
/// and policy evaluation use the same configured namespace.
///
/// The store owns the schema's action entities (the actions and the action
/// groups they belong to) and adds them to every evaluation, so a policy
/// such as `action in Action::"Mutating"` holds whether or not the entity
/// provider built its entities with the schema. The schema is authoritative:
/// a provider entity of an action type that differs from the schema's (or
/// that the schema does not declare) denies the request, see
/// [`PolicyEvaluator::is_authorized`].
pub struct PolicyStore {
    policies: PoliciesByAction,
    schema: Schema,
    authorizer: Authorizer,
    /// The schema's action entities with their group membership.
    action_entities: Entities,
    /// The entity types of the schema's actions. A provider entity of one
    /// of these types is an action entity and is checked against the schema.
    action_types: HashSet<EntityTypeName>,
    /// Whether any policy or template reads the `context` variable.
    mentions_context: bool,
    /// The step-ups the policies' `@step_up` annotations name, weakest
    /// first, without repeats.
    step_ups: Vec<crate::authn::assurance::StepUp>,
    /// [`policy_set_digest`] of the text this store was built from.
    digest: String,
    /// The store a reload put in force, when this one has been replaced. It
    /// never has a successor of its own: a reload points the original at the
    /// newest, so the chain stays one link long.
    successor: ArcSwapOption<PolicyStore>,
    /// The live gates handles over this store that have no context
    /// provider. While it is not zero the store refuses a set that reads
    /// `context` (`store/interlock.rs`).
    context_free: std::sync::Mutex<usize>,
}

/// Why the provider's entities could not be evaluated with the schema's
/// action entities.
enum ActionEntitiesError {
    /// The provider supplied an action entity that is not the schema's:
    /// different parents or attributes, or an action the schema does not
    /// declare.
    Conflict(EntityUid),
    /// Cedar refused the merged entity set.
    Merge(Box<cedar_policy::entities_errors::EntitiesError>),
}

impl PolicyStore {
    /// The deepest policy [`from_text`](Self::from_text) accepts, by Cedar's
    /// count of expression depth.
    ///
    /// Cedar parses, validates, evaluates and drops a policy by recursion, a
    /// few stack frames for each level of nesting, so policy text nested deep
    /// enough exhausts the stack of the thread that loads it. A stack overflow
    /// aborts the process: nothing returns an error and no panic can be
    /// caught. So `from_text` parses with this limit and refuses a deeper
    /// policy or template with [`AuthzError::PolicyParse`] before Cedar
    /// recurses into it, at startup and at every
    /// [`reload`](super::session::AuthzStore::reload_policies), where a refusal
    /// keeps the policies in force.
    ///
    /// Cedar counts a level for each operator, attribute access, parenthesis,
    /// set, record and `if`, and two for each method call such as
    /// `.contains(..)` and each `!=`, `>`, `>=` and `is T in e`. An `unless`
    /// clause counts one more than a `when` clause, each clause after the
    /// first adds a level, as Cedar joins the clauses with `&&`, and the scope
    /// adds three, as Cedar joins it to the conditions as
    /// `principal && (action && (resource && conditions))`. A chain such as
    /// `a || b || c` nests to the left, a level for each operator in it, so a
    /// long list of alternatives is better written as one set:
    /// `principal in [Role::"a", Role::"b", Role::"c"]` stays a few levels
    /// deep however many roles it names.
    ///
    /// The value is measured, in a debug build of cedar-policy 4.16.0 on
    /// aarch64 macOS: a policy at the limit nested in the costliest ways
    /// measured (attribute access, records, sets, method calls,
    /// conditionals or parentheses, each inside itself) loads in at most
    /// 1329 KiB of stack, and loads and decides in at most 1505 KiB, and
    /// each level more costs up to about 52 KiB. The tests load and decide
    /// such policies on a stack 256 KiB smaller than 2 MiB, a Tokio
    /// worker's default, so on every platform they run on a policy at the
    /// limit leaves at least 256 KiB of a worker's stack for its caller's
    /// frames. The limit is well above the deepest policy in axess's
    /// examples and documentation, and leaves room for a chain of twenty
    /// alternatives beside a tenant check.
    pub const POLICY_DEPTH_LIMIT: usize = 28;

    /// The deepest type a schema may hold for [`from_text`](Self::from_text),
    /// with each common type it names put in place of the reference,
    /// counting a level for each record, set and reference to a common type.
    ///
    /// Cedar resolves a reference to a common type by putting the type's
    /// definition in its place, and builds, compares and drops types by
    /// recursion. A chain of common types, each a record holding a reference
    /// to the next, is JSON a few levels deep that Cedar turns into a type as
    /// deep as the chain, and a chain long enough exhausts the stack of the
    /// thread reading the schema and aborts the process. Cedar has no depth
    /// limit for a schema, so `from_text` measures the schema's JSON first and
    /// refuses a deeper type with [`AuthzError::SchemaParse`], at startup and
    /// at every reload, where a refusal keeps the policies in force.
    ///
    /// Cedar reads a schema with a JSON parser that refuses values nested
    /// more than 128 deep, so a type written out in full, with no reference,
    /// stays under the limit: only common types take a type past it. In a
    /// debug build of cedar-policy 4.16.0 on aarch64 macOS, a chain of 128
    /// records, twice what the limit lets through, is read in 161 KiB of
    /// stack, where a chain of about 1,550 exhausts a 2 MiB stack, and sets
    /// written out in full as deep as the JSON parser allows are read in 929
    /// KiB.
    pub const SCHEMA_DEPTH_LIMIT: usize = 128;

    /// Compile a policy store from Cedar policy text and a JSON schema string.
    ///
    /// Both strings are validated at construction time: any parse or schema
    /// error is returned immediately so misconfiguration fails at startup.
    /// Text with a policy or template nested deeper than
    /// [`POLICY_DEPTH_LIMIT`](Self::POLICY_DEPTH_LIMIT) is refused with
    /// [`AuthzError::PolicyParse`], and a schema with a type nested deeper than
    /// [`SCHEMA_DEPTH_LIMIT`](Self::SCHEMA_DEPTH_LIMIT) with
    /// [`AuthzError::SchemaParse`].
    pub fn from_text(policy_text: &str, schema_json: &str) -> Result<Self, AuthzError> {
        let policy_set =
            PolicySet::from_str_with_depth_limit(policy_text, Self::POLICY_DEPTH_LIMIT)
                .map_err(|e| AuthzError::PolicyParse(describe_parse_errors(&e, policy_text)))?;

        schema_depth::check(schema_json, Self::SCHEMA_DEPTH_LIMIT)?;
        let schema = Schema::from_json_str(schema_json)
            .map_err(|e| AuthzError::SchemaParse(format!("{e:?}")))?;

        validate_policies(&policy_set, &schema)?;

        let action_entities = schema
            .action_entities()
            .map_err(|e| AuthzError::SchemaParse(format!("{e:?}")))?;
        let action_types = action_entities
            .iter()
            .map(|action| action.uid().type_name().clone())
            .collect();

        let mentions_context = context_use::reads_context(&policy_set);
        let step_ups = step_up::annotated_step_ups(&policy_set)?;

        Ok(Self {
            policies: PoliciesByAction::new(policy_set, &action_entities),
            mentions_context,
            step_ups,
            digest: policy_set_digest(policy_text, schema_json),
            schema,
            authorizer: Authorizer::new(),
            action_entities,
            action_types,
            successor: ArcSwapOption::empty(),
            context_free: std::sync::Mutex::new(0),
        })
    }

    /// The digest of the policy set this object decides with now, see
    /// [`policy_set_digest`]: after a reload, the reloaded set's.
    pub fn digest(&self) -> String {
        match self.successor.load().as_deref() {
            Some(next) => next.digest.clone(),
            None => self.digest.clone(),
        }
    }

    /// The digest of the text this object was built from, whatever has been
    /// reloaded since. Prefer [`digest`](Self::digest).
    pub fn original_digest(&self) -> &str {
        &self.digest
    }

    /// Whether any policy or template reads the `context` variable. A request
    /// evaluated on an empty context against such a store is missing its
    /// context provider, which is why
    /// [`AuthzGates::new`](super::gate::AuthzGates::new) refuses such a store
    /// without one. The answer follows a reload; a reload to a set that reads
    /// `context` is refused while a gates handle without a context provider
    /// holds the store.
    ///
    /// The answer comes from Cedar's syntax tree of each policy and template,
    /// not from their text: the word in a comment, a string, an attribute
    /// name, an entity id or an annotation is not a read, and a template
    /// counts whether or not a policy is linked to it. A policy Cedar gives
    /// no syntax tree for counts as a read and is named in a warning.
    pub fn mentions_context(&self) -> bool {
        match self.successor.load().as_deref() {
            Some(next) => next.mentions_context,
            None => self.mentions_context,
        }
    }

    /// The provider's entities plus the schema's action entities.
    ///
    /// Cedar adds the action entities (with their `memberOf` groups) only
    /// when entities are built against the schema; a provider that passes no
    /// schema leaves them out, and `action in Action::"Group"` is then false
    /// without any error, which would silently disable a `forbid` written
    /// over an action group. The missing actions are added. An action entity
    /// the provider did supply must be the schema's: a parentless
    /// `Action::"Delete"` from a provider would otherwise stand in for the
    /// schema's and take the action out of its groups. Such a conflict is a
    /// provider (or cache writer) fault, so it is reported rather than
    /// repaired: the caller denies. Cedar applies the same rule when entities
    /// are built with the schema; this extends it to entities built without.
    fn with_action_entities<'a>(
        &self,
        entities: &'a Entities,
    ) -> Result<Cow<'a, Entities>, ActionEntitiesError> {
        let mut absent = self.action_entities.len();
        for supplied in entities
            .iter()
            .filter(|entity| self.action_types.contains(entity.uid().type_name()))
        {
            let uid = supplied.uid();
            let matches_schema = self
                .action_entities
                .get(&uid)
                .is_some_and(|schema_action| schema_action.deep_eq(supplied));
            if !matches_schema {
                return Err(ActionEntitiesError::Conflict(uid));
            }
            absent -= 1;
        }
        if absent == 0 {
            return Ok(Cow::Borrowed(entities));
        }
        // The merge is the union of the two whichever is added to the other,
        // and costs what is added: so the smaller is.
        let merged = if entities.len() < absent {
            let supplied = entities
                .iter()
                .filter(|entity| self.action_entities.get(&entity.uid()).is_none());
            self.action_entities
                .clone()
                .add_entities(supplied.cloned(), None)
        } else {
            let missing = self
                .action_entities
                .iter()
                .filter(|action| entities.get(&action.uid()).is_none());
            entities.clone().add_entities(missing.cloned(), None)
        };
        merged
            .map(Cow::Owned)
            .map_err(|e| ActionEntitiesError::Merge(Box::new(e)))
    }

    /// The Cedar schema this object decides with now (e.g. for entity
    /// provider validation): after a reload, the reloaded set's. It is
    /// returned by value because a reload may replace the set while a
    /// borrow lives.
    pub fn schema(&self) -> Schema {
        match self.successor.load().as_deref() {
            Some(next) => next.schema.clone(),
            None => self.schema.clone(),
        }
    }

    /// The schema this object was built with, whatever has been reloaded
    /// since. Prefer [`schema`](Self::schema).
    pub fn original_schema(&self) -> &Schema {
        &self.schema
    }
}

/// The rendered principal, action and resource of a decision, kept only
/// while the decision event is enabled.
struct DecisionSubject {
    principal: String,
    action: String,
    resource: String,
}

impl DecisionSubject {
    /// Render the three UIDs, or `None` when no subscriber is interested in
    /// the decision event.
    fn capture(principal: &EntityUid, action: &EntityUid, resource: &EntityUid) -> Option<Self> {
        tracing::enabled!(target: "axess::authz::decision", tracing::Level::INFO).then(|| Self {
            principal: principal.to_string(),
            action: action.to_string(),
            resource: resource.to_string(),
        })
    }
}

impl PolicyEvaluator for PolicyStore {
    fn is_authorized(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> AuthzDecision {
        match self.successor.load().as_deref() {
            Some(next) => next.decide(entities, principal, action, resource, context),
            None => self.decide(entities, principal, action, resource, context),
        }
    }

    fn mentions_context(&self) -> bool {
        PolicyStore::mentions_context(self)
    }

    fn schema(&self) -> Option<Schema> {
        Some(PolicyStore::schema(self))
    }

    fn digest(&self) -> Option<String> {
        Some(PolicyStore::digest(self))
    }

    fn step_up_for(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> Option<crate::authn::assurance::StepUp> {
        let request = step_up::DeniedRequest {
            entities,
            principal,
            action,
            resource,
            context,
        };
        match self.successor.load().as_deref() {
            Some(next) => next.step_up_for_denied(request),
            None => self.step_up_for_denied(request),
        }
    }

    fn as_policy_store(&self, _: sealed::Token) -> Option<&PolicyStore> {
        Some(self)
    }
}

impl PolicyStore {
    /// One decision against this store's own set.
    fn decide(
        &self,
        entities: &Entities,
        principal: EntityUid,
        action: EntityUid,
        resource: EntityUid,
        context: Context,
    ) -> AuthzDecision {
        // Captured before move into Request for the audit event, and only when
        // a subscriber listens to the decision target: rendering three UIDs
        // per decision is wasted work otherwise.
        let subject = DecisionSubject::capture(&principal, &action, &resource);
        let started = tokio::time::Instant::now();

        let cedar_req = match Request::new(principal, action, resource, context, Some(&self.schema))
        {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("Cedar request validation failed: {e:?}");
                if let Some(subject) = &subject {
                    tracing::info!(
                        target: "axess::authz::decision",
                        principal = %subject.principal,
                        action = %subject.action,
                        resource = %subject.resource,
                        decision = "deny",
                        reason = "request_validation_failed",
                        latency_us = started.elapsed().as_micros() as u64,
                    );
                }
                return AuthzDecision::Deny;
            }
        };

        let entities = match self.with_action_entities(entities) {
            Ok(entities) => entities,
            Err(e) => {
                let reason = match &e {
                    ActionEntitiesError::Conflict(uid) => {
                        tracing::error!(
                            action_entity = %uid,
                            "entity provider supplied an action entity that is not the schema's: denied"
                        );
                        "action_entities_conflict"
                    }
                    ActionEntitiesError::Merge(e) => {
                        tracing::error!("Cedar action entities could not be merged: denied: {e:?}");
                        "action_entities_merge_failed"
                    }
                };
                if let Some(subject) = &subject {
                    tracing::info!(
                        target: "axess::authz::decision",
                        principal = %subject.principal,
                        action = %subject.action,
                        resource = %subject.resource,
                        decision = "deny",
                        reason = reason,
                        latency_us = started.elapsed().as_micros() as u64,
                    );
                }
                return AuthzDecision::Deny;
            }
        };

        let policies = self.policies.of(cedar_req.action());
        let response = self
            .authorizer
            .is_authorized(&cedar_req, policies, &entities);

        // Log diagnostics server-side for debugging (never in API response)
        let diagnostics = response.diagnostics();
        // Read only when a subscriber listens: the log macros evaluate their
        // fields then alone.
        let reasons = || -> Vec<String> { diagnostics.reason().map(ToString::to_string).collect() };
        let errors: Vec<String> = diagnostics.errors().map(|e| e.to_string()).collect();

        let latency_us = started.elapsed().as_micros() as u64;

        // Fail closed on any evaluation error. Cedar skips a policy whose
        // evaluation errors, so a `forbid` that fails (an attribute of the
        // wrong type, an overflow) stops forbidding and the `permit` beside it
        // allows. Whatever the decision, a request any policy could not
        // evaluate is denied, and said so at error level.
        if !errors.is_empty() {
            tracing::error!(
                errors = ?errors,
                "Cedar policy evaluation errors: denied"
            );
            if let Some(subject) = &subject {
                tracing::info!(
                    target: "axess::authz::decision",
                    principal = %subject.principal,
                    action = %subject.action,
                    resource = %subject.resource,
                    decision = "deny",
                    reason = "policy_evaluation_error",
                    latency_us = latency_us,
                );
            }
            return AuthzDecision::Deny;
        }

        match response.decision() {
            Decision::Allow => {
                tracing::trace!(reasons = ?reasons(), "Cedar: allowed");
                // Structured audit event; see `axess::authz::audit` module
                // docs for the documented schema and target.
                if let Some(subject) = &subject {
                    tracing::info!(
                        target: "axess::authz::decision",
                        principal = %subject.principal,
                        action = %subject.action,
                        resource = %subject.resource,
                        decision = "allow",
                        reasons = ?reasons(),
                        latency_us = latency_us,
                    );
                }
                AuthzDecision::Allow
            }
            Decision::Deny => {
                tracing::debug!(reasons = ?reasons(), "Cedar: denied");
                if let Some(subject) = &subject {
                    tracing::info!(
                        target: "axess::authz::decision",
                        principal = %subject.principal,
                        action = %subject.action,
                        resource = %subject.resource,
                        decision = "deny",
                        reasons = ?reasons(),
                        latency_us = latency_us,
                    );
                }
                AuthzDecision::Deny
            }
        }
    }
}

// ── UID builder helpers ───────────────────────────────────────────────────────

/// Build a Cedar `EntityUid` from a type name, id, and namespace.
///
/// Produces `{namespace}::{type_name}::"id"`.
pub(super) fn make_uid(
    namespace: &str,
    type_name: &str,
    id: &str,
) -> Result<EntityUid, AuthzError> {
    // Built from the type name and the id as DATA, never by formatting Cedar
    // source and parsing it back: a parsed id decodes `\u{61}lice` to
    // `alice` and chokes on `"` or `\`, so two ids could name one entity.
    super::provider::make_entity_uid(namespace, type_name, id)
}

/// The argument of [`PolicyEvaluator::as_policy_store`]. The module is
/// private and the field is the store module's, so no code outside axess can
/// name the type or make one: the method can be neither called nor
/// overridden there.
mod sealed {
    /// Proof that the caller is the store module.
    pub struct Token(pub(super) ());
}

mod by_action;
mod context_use;
mod interlock;
mod schema_depth;
mod snapshot;
mod step_up;

pub(crate) use interlock::policy_store_of;
pub(crate) use snapshot::Snapshot;

#[cfg(test)]
mod by_action_tests;

#[cfg(test)]
mod decision_log;

#[cfg(test)]
mod authz_store_tests;

#[cfg(test)]
mod context_use_tests;

#[cfg(test)]
mod interlock_tests;

#[cfg(test)]
mod snapshot_tests;
