//! Policy text is parsed under a depth limit: text nested deeper than
//! [`PolicyStore::POLICY_DEPTH_LIMIT`] is refused with an error, at load and
//! at reload, where parsing it could exhaust the stack and abort the process,
//! and a refused reload keeps the set in force. The Cedar language that
//! ships takes the variadic form of `isInRange`.
//!
//! Every load here runs on a thread with a 2 MiB stack, a Tokio worker's
//! default, and a policy at the limit on a stack [`CALLER_RESERVE`] smaller,
//! so a test that passes in a debug build shows that the load fits a worker's
//! stack with at least that much left for the caller's frames, on the
//! platform the test runs on.

use axess_core::authz::{
    AuthzDecision, AuthzEntityProvider, AuthzError, AuthzStore, PolicyEvaluator, PolicyStore,
    ProviderError, make_entity_uid,
};
use axess_core::metrics::{AuthzCacheMetrics, MetricSinks};
use axess_testing::mock_tracing::PrintedLines;
use cedar_policy::{Context, Entities, EntityUid, RestrictedExpression, Schema};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const LIMIT: usize = PolicyStore::POLICY_DEPTH_LIMIT;

/// The stack of each load: a Tokio worker thread's default size.
const STACK_BYTES: usize = 2 * 1024 * 1024;

/// The least a policy at the limit leaves of [`STACK_BYTES`] for the frames
/// of the code that loads it and decides with it: the at-limit test runs on
/// a stack this much smaller.
const CALLER_RESERVE: usize = 256 * 1024;

/// Cedar counts a policy's scope as three levels, as it evaluates
/// `principal && (action && (resource && conditions))`, so a policy with one
/// condition `n` deep is `n + 3` deep.
const SCOPE_LEVELS: usize = 3;

/// Far past the limit, and deep enough that a parse with no limit exhausts a
/// 2 MiB stack.
const FAR_PAST: usize = 10_000;

const SCHEMA: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "memberOfTypes": [] },
            "Resource": { "memberOfTypes": [] }
        },
        "actions": {
            "View": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes": ["Resource"]
                }
            }
        }
    }
}"#;

/// [`SCHEMA`] with the address the request came from in the context.
const SCHEMA_WITH_SOURCE: &str = r#"{
    "App": {
        "entityTypes": {
            "User": { "memberOfTypes": [] },
            "Resource": { "memberOfTypes": [] }
        },
        "actions": {
            "View": {
                "appliesTo": {
                    "principalTypes": ["User"],
                    "resourceTypes": ["Resource"],
                    "context": {
                        "type": "Record",
                        "attributes": {
                            "source": { "type": "Extension", "name": "ipaddr" }
                        }
                    }
                }
            }
        }
    }
}"#;

const VIEW_DOC1: &str = r#"permit(principal == App::User::"alice", action == App::Action::"View", resource == App::Resource::"doc1");"#;

/// Ways a policy grows deep, each nested inside itself. Attribute access and
/// records cost the most stack for each level Cedar counts, in a load and a
/// decision together; shapes mixed inside one another were measured to cost
/// less.
#[derive(Clone, Copy, Debug)]
enum Nesting {
    /// `{a: {a: true}} == {a: {a: true}}`.
    Records,
    /// `{a: {a: true}}.a.a == true`: each access is a level, as each record is.
    Attributes,
    /// `[[[1]]].contains([[1]]) && [[1]].contains([1])`: a method call is two
    /// levels.
    Calls,
    /// `[[true]] == [[true]]`.
    Sets,
    /// `((true))`.
    Parentheses,
    /// `if true then if true then true else false else false`.
    Conditionals,
    /// `true && true && true`: each operator nests the operands before it.
    Conjunction,
    /// `when { true } when { true }`: the clauses are joined by `&&`.
    Clauses,
}

const NESTINGS: [Nesting; 8] = [
    Nesting::Records,
    Nesting::Attributes,
    Nesting::Calls,
    Nesting::Sets,
    Nesting::Parentheses,
    Nesting::Conditionals,
    Nesting::Conjunction,
    Nesting::Clauses,
];

/// An unscoped permit, `depth` deep by Cedar's count, whose condition holds.
fn nested(nesting: Nesting, depth: usize) -> String {
    let levels = depth - SCOPE_LEVELS;
    let head = "permit(principal, action, resource)";
    // The `==` of a comparison is a level of its own.
    let compared = |open: &str, close: &str| {
        let side = format!(
            "{}true{}",
            open.repeat(levels - 1),
            close.repeat(levels - 1)
        );
        format!("{head} when {{ {side} == {side} }};")
    };
    match nesting {
        Nesting::Records => compared("{a: ", "}"),
        Nesting::Attributes => {
            // Each record and each access is a level and the `==` one more,
            // so parentheses make up an even count.
            let pairs = (levels - 1) / 2;
            let accessed = format!(
                "{}true{}{}",
                "{a: ".repeat(pairs),
                "}".repeat(pairs),
                ".a".repeat(pairs)
            );
            if levels % 2 == 1 {
                format!("{head} when {{ {accessed} == true }};")
            } else {
                format!("{head} when {{ ({accessed}) == true }};")
            }
        }
        Nesting::Calls => {
            // The `&&` is a level, the call two and the set around `inner`
            // one, so `inner` holds the rest.
            let sets = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
            let inner = sets(levels - 4);
            let less = sets(levels - 5);
            format!("{head} when {{ [{inner}].contains({inner}) && {inner}.contains({less}) }};")
        }
        Nesting::Sets => compared("[", "]"),
        Nesting::Parentheses => format!(
            "{head} when {{ {}true{} }};",
            "(".repeat(levels),
            ")".repeat(levels)
        ),
        Nesting::Conditionals => format!(
            "{head} when {{ {}true{} }};",
            "if true then ".repeat(levels),
            " else false".repeat(levels)
        ),
        Nesting::Conjunction => {
            format!(
                "{head} when {{ {} }};",
                vec!["true"; levels + 1].join(" && ")
            )
        }
        Nesting::Clauses => format!("{head}{};", " when { true }".repeat(levels + 1)),
    }
}

/// `work` on a thread of its own with a stack of `stack_bytes`.
fn on_a_stack_of<T: Send + 'static>(
    stack_bytes: usize,
    work: impl FnOnce() -> T + Send + 'static,
) -> T {
    std::thread::Builder::new()
        .stack_size(stack_bytes)
        .spawn(work)
        .expect("a thread starts")
        .join()
        .expect("the work does not panic")
}

fn view(store: &PolicyStore, context: Context) -> AuthzDecision {
    store.is_authorized(
        &Entities::empty(),
        r#"App::User::"alice""#.parse().expect("a uid"),
        r#"App::Action::"View""#.parse().expect("a uid"),
        r#"App::Resource::"doc1""#.parse().expect("a uid"),
        context,
    )
}

/// `work` on a thread of its own with a stack of [`STACK_BYTES`].
fn on_a_small_stack<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    on_a_stack_of(STACK_BYTES, work)
}

/// Loads `policy_text`, decides one request with it and drops it, all on a
/// stack of `stack_bytes`.
fn load_and_decide(policy_text: String, stack_bytes: usize) -> Result<AuthzDecision, AuthzError> {
    on_a_stack_of(stack_bytes, move || {
        PolicyStore::from_text(&policy_text, SCHEMA).map(|store| view(&store, Context::empty()))
    })
}

#[test]
fn a_policy_at_the_limit_loads_and_decides() {
    for nesting in NESTINGS {
        let decided = load_and_decide(nested(nesting, LIMIT), STACK_BYTES - CALLER_RESERVE);
        assert!(
            matches!(decided, Ok(AuthzDecision::Allow)),
            "{nesting:?}: {decided:?}"
        );
    }
}

#[test]
fn a_policy_one_level_past_the_limit_is_refused() {
    for nesting in NESTINGS {
        let refused = load_and_decide(nested(nesting, LIMIT + 1), STACK_BYTES);
        assert!(
            matches!(refused, Err(AuthzError::PolicyParse(_))),
            "{nesting:?}: {refused:?}"
        );
    }
}

#[test]
fn a_policy_nested_far_past_the_limit_is_refused_without_exhausting_the_stack() {
    for nesting in NESTINGS {
        let refused = load_and_decide(nested(nesting, FAR_PAST), STACK_BYTES);
        assert!(
            matches!(refused, Err(AuthzError::PolicyParse(_))),
            "{nesting:?}: {refused:?}"
        );
    }
}

#[test]
fn a_refused_policy_is_named_by_its_line_and_column_and_not_copied() {
    let deep = nested(Nesting::Records, FAR_PAST);
    let message = match load_and_decide(format!("{VIEW_DOC1}\n{deep}"), STACK_BYTES) {
        Err(AuthzError::PolicyParse(message)) => message,
        other => panic!("{other:?}"),
    };
    assert!(message.starts_with("line 2, column 1: "), "{message:.200}");
    assert!(
        message.contains(&format!("limit of {LIMIT}")),
        "{message:.200}"
    );
    assert!(
        message.len() < 200,
        "{} bytes: {message:.200}",
        message.len()
    );

    let syntax = format!("{VIEW_DOC1}\npermit(principal, action, resource) when {{ true );");
    let message = match PolicyStore::from_text(&syntax, SCHEMA) {
        Err(AuthzError::PolicyParse(message)) => message,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("the text loaded"),
    };
    assert!(message.starts_with("line 2, column "), "{message}");
    assert!(!message.contains(VIEW_DOC1), "{message}");
}

/// Builds no entities, and fits any schema.
struct NoEntities;

impl AuthzEntityProvider for NoEntities {
    type ResourceId = String;

    async fn entities_for(
        &self,
        _: &EntityUid,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        Ok(Entities::empty())
    }

    async fn entities_for_tenant(
        &self,
        _: &EntityUid,
        _: Option<&str>,
        _: &String,
        _: &EntityUid,
    ) -> Result<Entities, ProviderError> {
        Ok(Entities::empty())
    }

    fn resource_uid(&self, id: &String) -> Result<EntityUid, AuthzError> {
        make_entity_uid("App", "Resource", id)
    }

    fn validate_schema(&self, _: &Schema) -> Result<(), AuthzError> {
        Ok(())
    }
}

/// Counts the reloads refused.
#[derive(Default)]
struct Refusals(AtomicUsize);

impl AuthzCacheMetrics for Refusals {
    fn authz_policy_reload_refused(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// Each refusal is counted and logged, and the warning does not copy the
/// text. This test alone in its binary reaches the warning's callsite, so the
/// subscriber it installs is there when the callsite is first reached.
#[test]
fn a_reload_with_text_nested_too_deep_is_refused_and_the_set_in_force_holds() {
    let refusals = Arc::new(Refusals::default());
    let printed = PrintedLines::new();
    let metrics = MetricSinks::noop().with_authz_cache(refusals.clone());
    let writer = printed.clone();
    on_a_small_stack(move || {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(writer)
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                let evaluator =
                    Arc::new(PolicyStore::from_text(VIEW_DOC1, SCHEMA).expect("policy"));
                let store = Arc::new(
                    AuthzStore::try_new(evaluator, Arc::new(NoEntities), "App")
                        .expect("store")
                        .with_metrics(metrics),
                );
                let before = store.policy_digest();

                for depth in [LIMIT + 1, FAR_PAST] {
                    let refused = store
                        .reload_policies(&nested(Nesting::Records, depth), SCHEMA)
                        .await;
                    assert!(
                        matches!(refused, Err(AuthzError::PolicyParse(_))),
                        "{depth}: {refused:?}"
                    );
                }

                let viewer = store.for_user_id("alice").expect("session");
                assert_eq!(
                    viewer.is_permitted("View", &"doc1".to_string()).await,
                    Ok(true),
                    "the set in force still decides"
                );
                assert_eq!(store.policy_digest(), before);
            });
        });
    });

    assert_eq!(
        refusals.0.load(Ordering::SeqCst),
        2,
        "each refusal is counted"
    );
    let warned: Vec<String> = printed
        .lines()
        .into_iter()
        .filter(|line| line.contains("policy reload refused"))
        .collect();
    assert_eq!(warned.len(), 2, "each refusal is logged: {warned:.300?}");
    for line in &warned {
        assert!(line.len() < 400, "{} bytes: {line:.300}", line.len());
    }
}

#[test]
fn the_variadic_form_of_is_in_range_validates_and_evaluates() {
    let policy = r#"permit(principal, action == App::Action::"View", resource)
        when { context.source.isInRange(ip("10.0.0.0/8"), ip("192.168.0.0/16")) };"#;
    let store = PolicyStore::from_text(policy, SCHEMA_WITH_SOURCE)
        .expect("the policy validates against the schema");
    let from = |address: &str| {
        let source = RestrictedExpression::new_ip(address);
        let context = Context::from_pairs([("source".to_string(), source)]).expect("a context");
        view(&store, context)
    };

    assert_eq!(from("10.1.2.3"), AuthzDecision::Allow, "in the first range");
    assert_eq!(
        from("192.168.7.9"),
        AuthzDecision::Allow,
        "in the second range"
    );
    assert_eq!(from("172.16.0.1"), AuthzDecision::Deny, "in neither");
}
