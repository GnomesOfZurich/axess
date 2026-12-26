//! Tests of the resource templates the gate takes and the entity names it
//! builds from them: a value is the id under the template's type, whole.

use std::collections::{HashMap, HashSet};

use cedar_policy::{Entities, Entity};

use super::template::{resource_template_fault, type_id_separator};
use super::*;
use crate::authn::service::AuthnService;
use crate::testing::mock_authn::{MockFactorStore, MockIdentityStore};

const SCHEMA: &str = r#"{"App": {"entityTypes": {"User": {}, "Doc": {}},
    "actions": {"Read": {"appliesTo": {"principalTypes": ["User"],
    "resourceTypes": ["Doc"]}}}}}"#;

/// The principal and the resource, with no attributes.
struct NoEntities;

impl RequestEntityProvider for NoEntities {
    fn entities_for<'a>(
        &'a self,
        _: &'a ReadOnlySession,
        principal: &'a EntityUid,
        resource: &'a EntityUid,
        _: &'a EntityUid,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Entities, ProviderError>> + Send + 'a>,
    > {
        let build = |uid: &EntityUid| {
            Entity::new(uid.clone(), HashMap::new(), HashSet::new())
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        };
        let entities = build(principal).and_then(|p| {
            let r = build(resource)?;
            Entities::from_entities([p, r], None)
                .map_err(|e| ProviderError::undecided(format!("{e:?}")))
        });
        Box::pin(async move { entities })
    }
}

/// A handle in `namespace` over a store that never reads `context`.
fn gates(namespace: &str) -> AuthzGates {
    let store = PolicyStore::from_text("permit (principal, action, resource);", SCHEMA)
        .expect("the policy is valid");
    let validator = AuthnService::builder(MockIdentityStore::new(), MockFactorStore::new())
        .build()
        .session_validator();
    AuthzGates::new(
        Arc::new(store),
        Arc::new(NoEntities),
        None,
        validator,
        namespace.to_owned(),
    )
    .expect("the handle builds")
}

/// The principal, action and resource the gate of `action` on `template`
/// in `namespace` decides on, for the user `user_id` and the path value
/// `value` (read only when the template has a placeholder).
fn uids<const PATH: bool>(
    namespace: &str,
    template: ResourceTemplate<PATH>,
    value: &str,
    user_id: &str,
) -> (EntityUid, EntityUid, EntityUid) {
    let spec = gates(namespace).spec("Read", template);
    let resource = match &spec.resource {
        SpecResource::Literal(uid) => Resource::Literal(uid),
        SpecResource::Parameter { resource_type, .. } => Resource::Value {
            resource_type,
            value,
        },
    }
    .uid();
    (spec.principal(user_id), spec.action.clone(), resource)
}

const DOC: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{id}");

#[test]
fn unicode_escape_in_user_id_stays_data() {
    let (principal, _, _) = uids("App", DOC, "x", r"al\u{69}ce");
    assert_eq!(principal.id().unescaped(), r"al\u{69}ce");
    assert_ne!(principal.id().unescaped(), "alice");
}

#[test]
fn quote_and_escape_in_path_param_stay_data() {
    let value = r#"a" } \u{41}"#;
    let (_, _, resource) = uids("App", DOC, value, "u1");
    assert_eq!(resource.id().unescaped(), value);
    assert_eq!(resource.type_name().to_string(), "App::Doc");
}

#[test]
fn namespaced_type_keeps_its_whole_namespace() {
    let template = ResourceTemplate::<true>::checked("Sub::Document:{id}");
    let (_, _, r) = uids("MyApp", template, "d1", "u1");
    assert_eq!(r.type_name().to_string(), "MyApp::Sub::Document");
    assert_eq!(r.id().unescaped(), "d1");
}

#[test]
fn two_level_namespace_argument_is_kept() {
    let template = ResourceTemplate::<true>::checked("Document:{id}");
    let (principal, action, r) = uids("MyApp::Sub", template, "d1", "u1");
    assert_eq!(r.type_name().to_string(), "MyApp::Sub::Document");
    assert_eq!(principal.type_name().to_string(), "MyApp::Sub::User");
    assert_eq!(action.type_name().to_string(), "MyApp::Sub::Action");
    assert_eq!(action.id().unescaped(), "Read");
}

/// A handle in no namespace names its types bare.
#[test]
fn an_empty_namespace_names_the_types_alone() {
    let (principal, action, r) = uids("", DOC, "d1", "u1");
    assert_eq!(principal.type_name().to_string(), "User");
    assert_eq!(action.type_name().to_string(), "Action");
    assert_eq!(r.type_name().to_string(), "Doc");
}

/// A value that names a type, or holds a separator or a quote, is the id
/// under the template's type, whole: nothing in a value is read.
#[test]
fn path_value_with_double_colon_or_quote_cannot_change_the_type() {
    for value in [
        "Admin::Root",
        r#"x"::A::"y"#,
        "A::B:C",
        "::",
        "Admin:1",
        "t1/x",
        "doc:tpl:x",
        r#"x"A"y"#,
        "Platform::global",
        r#"App::Platform::"global""#,
    ] {
        let (_, _, r) = uids("App", DOC, value, "u1");
        assert_eq!(r.type_name().to_string(), "App::Doc", "{value}");
        assert_eq!(r.id().unescaped(), value);
    }
}

/// A literal id is the template's own; no value is read for it.
#[test]
fn parameterless_template_builds_from_the_literal_alone() {
    let template = ResourceTemplate::<false>::checked("Platform:global");
    for value in ["", "other"] {
        let (_, _, r) = uids("App", template, value, "u1");
        assert_eq!(r.type_name().to_string(), "App::Platform");
        assert_eq!(r.id().unescaped(), "global");
    }
}

/// A namespace that is not a Cedar name is refused where the handle is
/// built, and so is a derived one, so no gate builds a name in it.
#[test]
fn a_namespace_that_is_not_a_cedar_name_is_refused_where_the_handle_is_built() {
    for namespace in ["Bad Space", "if", "App::", "::App", "9App"] {
        let store = PolicyStore::from_text("permit (principal, action, resource);", SCHEMA)
            .expect("the policy is valid");
        let validator = AuthnService::builder(MockIdentityStore::new(), MockFactorStore::new())
            .build()
            .session_validator();
        let refused = AuthzGates::new(
            Arc::new(store),
            Arc::new(NoEntities),
            None,
            validator,
            namespace,
        );
        assert!(
            matches!(refused, Err(AuthzError::InvalidNamespace(_))),
            "{namespace}: {refused:?}"
        );
        assert!(
            matches!(
                gates("App").in_namespace(namespace),
                Err(AuthzError::InvalidNamespace(_))
            ),
            "{namespace}"
        );
    }
}

#[test]
fn const_check_accepts_one_whole_placeholder_and_literals() {
    const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{id}");
    const _: ResourceTemplate<true> = ResourceTemplate::checked("Sub::Doc:{id}");
    const _: ResourceTemplate<true> = ResourceTemplate::checked("Document:{doc_id}");
    const _: ResourceTemplate<false> = ResourceTemplate::checked("Platform:global");
    const _: ResourceTemplate<false> = ResourceTemplate::checked("Doc:a:b");
    assert_eq!(type_id_separator("A::B:c"), Some(4));
    assert_eq!(type_id_separator("A::B"), None);
}

/// Whether a template's id is a placeholder is read from the text after its
/// first single `:`, so a `::` in the type is not the start of the id.
#[test]
fn a_placeholder_is_the_id_s_opening_brace() {
    for (template, placeholder) in [
        ("Doc:{id}", true),
        ("Sub::Doc:{id}", true),
        ("Platform:global", false),
        ("Doc:a:{b}", false),
        ("Doc:", false),
        ("Doc", false),
        ("Doc::{id}", false),
    ] {
        assert_eq!(has_path_placeholder(template), placeholder, "{template}");
    }
}

/// A type, then either one whole placeholder or a literal: the template is
/// split once, where the gate is built.
#[test]
fn a_template_splits_into_its_type_and_its_id() {
    assert_eq!(
        split_template("Sub::Doc:{doc_id}"),
        ("Sub::Doc", TemplateId::Parameter("doc_id"))
    );
    assert_eq!(
        split_template("Platform:global"),
        ("Platform", TemplateId::Literal("global"))
    );
    assert_eq!(
        split_template("Doc:a:b"),
        ("Doc", TemplateId::Literal("a:b"))
    );
}

/// Templates that name a resource pass the check.
#[test]
fn resource_templates_pass_the_check() {
    for template in [
        "Doc:{id}",
        "Sub::Doc:{id}",
        "A::B::C:{_x9}",
        "Document:{doc_id}",
        "Platform:global",
        "Doc:a:b",
        "Doc:x y",
        "_T:x",
        "Doc:$tenant",
    ] {
        assert_eq!(resource_template_fault(template), None, "{template}");
    }
    let checked = ResourceTemplate::<true>::checked("Sub::Doc:{id}");
    assert_eq!(checked.as_str(), "Sub::Doc:{id}");
}

/// Every template that joins values into an id, takes one from the session
/// or names no resource is refused, with its fault, the shape a resource
/// takes and where a tenant goes.
#[test]
fn every_template_that_is_not_one_names_its_fault_and_the_migration() {
    for (template, fault) in [
        ("Doc:{$tenant}/{id}", "session placeholder"),
        ("Doc:{$tenant}", "session placeholder"),
        ("Doc:{$user}", "session placeholder"),
        ("Doc:{a}/{b}", "more than one placeholder"),
        ("Doc:{a}{b}", "more than one placeholder"),
        ("Doc:d-{id}", "joins a text to its placeholder"),
        ("Doc:{id}.v2", "joins a text to its placeholder"),
        ("Doc:}{id}", "joins a text to its placeholder"),
        ("Doc:{id}}", "joins a text to its placeholder"),
        ("Doc:{id", "unclosed, unopened or empty brace"),
        ("Doc:{}", "unclosed, unopened or empty brace"),
        ("Doc:id}", "unclosed, unopened or empty brace"),
        ("Doc:a{", "unclosed, unopened or empty brace"),
        ("Doc:}{", "unclosed, unopened or empty brace"),
        ("Doc:", "empty id"),
        ("Doc", "no `:`"),
        ("Doc::{id}", "no `:`"),
        ("Doc:{na-me}", "not an ASCII identifier"),
        ("Doc:{1id}", "not an ASCII identifier"),
        ("{t}:x", "placeholder in its type"),
        ("Pre{t}:x", "placeholder in its type"),
        ("Bad Type:x", "not a Cedar name"),
        ("if:x", "not a Cedar name"),
        ("App::__cedar:x", "not a Cedar name"),
        ("A:::B:x", "not a Cedar name"),
        ("9Doc:x", "not a Cedar name"),
        (":x", "not a Cedar name"),
        ("::Doc:x", "not a Cedar name"),
        ("if::Doc:x", "not a Cedar name"),
        ("1::Doc:x", "not a Cedar name"),
    ] {
        let refusal = resource_template_fault(template)
            .unwrap_or_else(|| panic!("{template} passed the check"));
        for needle in [fault, "`Type:{name}`", "move the tenant into the entity"] {
            assert!(
                refusal.contains(needle),
                "{template}: {needle} not in {refusal}"
            );
        }
    }
}

/// A template checked by hand, not through the macro's `const`, that is not
/// one panics where it is built and never reaches a request.
#[test]
#[should_panic(expected = "session placeholder")]
fn a_hand_checked_template_that_is_not_one_panics_where_it_is_built() {
    let _ = ResourceTemplate::<true>::checked("Doc:{$tenant}/{id}");
}

/// A placeholder template checked as a literal one panics where the router
/// is built: the gate would read a parameter its type says it does not.
#[test]
#[should_panic(expected = "ResourceTemplate<false> takes a template whose id is a literal")]
fn a_placeholder_template_checked_as_a_literal_one_panics_in_a_let() {
    let _ = ResourceTemplate::<false>::checked("Doc:{id}");
}

/// A literal template checked as a placeholder one panics likewise.
#[test]
#[should_panic(expected = "ResourceTemplate<true> takes a template whose id is a path placeholder")]
fn a_literal_template_checked_as_a_placeholder_one_panics_in_a_let() {
    let _ = ResourceTemplate::<true>::checked("Platform:global");
}
