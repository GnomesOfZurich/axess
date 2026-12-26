//! Documented `tracing` schema for authorization decisions.
//!
//! axess emits a structured `tracing` event per Cedar evaluation inside
//! the [`PolicyEvaluator::is_authorized`](super::store::PolicyEvaluator::is_authorized)
//! impl on [`PolicyStore`](super::store::PolicyStore). Apps that need
//! audit logs route those events via `tracing-subscriber::Layer` to
//! wherever the audit needs to go: a file, an OpenTelemetry collector,
//! an Iggy/Kafka/Pulsar producer, a SIEM agent, etc.
//!
//! axess deliberately does **not** ship its own audit transport: the
//! `tracing` ecosystem already solves this and is the de facto Rust
//! pattern. This module documents the event shape so consumers can
//! filter and route confidently.
//!
//! # Event target
//!
//! All authorization-decision events use the target string:
//!
//! ```text
//! axess::authz::decision
//! ```
//!
//! The constant [`DECISION_TARGET`] holds this string; prefer it over
//! re-typing the literal so a future axess release can rename it
//! safely.
//!
//! # Event level
//!
//! `INFO`. Both allow and deny are emitted at the same level: both are
//! audit-relevant. Use `tracing-subscriber::filter::Targets` or a custom
//! `Layer::enabled` to drop allows in environments that only need
//! denies (rarely the right call for compliance regimes; keep both).
//!
//! # Event fields
//!
//! | Field | Type | Notes |
//! |---|---|---|
//! | `principal` | string (`Display` of `cedar_policy::EntityUid`) | e.g. `App::User::"alice"` |
//! | `action` | string (`Display` of `cedar_policy::EntityUid`) | e.g. `App::Action::"ViewLedger"` |
//! | `resource` | string (`Display` of `cedar_policy::EntityUid`) | e.g. `App::Ledger::"ledger-1"` |
//! | `decision` | string | `"allow"`, `"deny"` or `"undecided"` |
//! | `reasons` | `Debug` of `Vec<String>` | Cedar `PolicyId`s that produced the decision; empty for default-deny |
//! | `latency_us` | u64 | Cedar evaluation latency in microseconds |
//! | `reason` (optional) | string | Set when the decision is forced by a non-policy condition (e.g. `"request_validation_failed"`) |
//!
//! A denial that happens before Cedar is asked also emits the event, with
//! `decision = "deny"`, no `reasons` or `latency_us`, and one of these
//! `reason` values: `invalid_action`, `invalid_resource` (a UID could not
//! be built; `action` and `resource` are then the strings it would have been
//! built from), `principal_entity_conflict` (the provider supplied another
//! entity under the principal's UID), `principal_entity_merge_failed` (the
//! principal's entity could not be added to the provider's),
//! `entity_provider_denied` and `context_denied` (the provider refused the
//! request, [`ProviderError::Deny`](super::ProviderError::Deny)). A request
//! rejected for having no authenticated session (401) is not an
//! authorization decision and emits nothing here.
//!
//! A check that could not be made emits the event with `decision =
//! "undecided"`, so that a count of denials counts denials. The request was
//! not let through, and nothing said no. It has no `reasons` or `latency_us`
//! either, and one of these `reason` values: `session_unverified` (the
//! gate's session check got no answer from a store), `entity_provider_error`
//! and `context_error` (the provider could not answer,
//! [`ProviderError::Undecided`](super::ProviderError::Undecided); axess puts
//! no time limit on it, so one that never answers holds the request and
//! records nothing until a timeout of its own answers an error), and
//! `context_required` (a session begun without a context met a policy set
//! that reads `context`, after a reload). For `session_unverified` no name
//! is built yet: `principal` is the bare user id, empty when the session
//! itself could not be read, `action` the action as the gate names it, and
//! `resource` the gate's resource template. Alert on the two decisions
//! apart: a rise of `deny` is a policy set or an attacker, a rise of
//! `undecided` an outage.
//!
//! # Example: route audit to a file via tracing-subscriber
//!
//! ```
//! use tracing_subscriber::{filter::Targets, prelude::*};
//! # use axess_core::authz::{PolicyEvaluator, PolicyStore, make_action_uid, make_entity_uid};
//! # use cedar_policy::{Context, Entities};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let directory = tempfile::tempdir()?;
//! # let audit_log = directory.path().join("audit.log");
//!
//! let audit_file = std::fs::OpenOptions::new().create(true).append(true).open(&audit_log)?;
//! let audit_layer = tracing_subscriber::fmt::layer().with_ansi(false).with_writer(audit_file);
//! let audit_filter = Targets::new().with_target(
//!     axess_core::authz::audit::DECISION_TARGET,
//!     tracing::Level::INFO,
//! );
//!
//! tracing_subscriber::registry()
//!     .with(tracing_subscriber::fmt::layer())                  // app logs
//!     .with(audit_layer.with_filter(audit_filter))             // audit -> file
//!     .try_init()?;
//! # let schema = r#"{ "MyApp": {
//! #     "entityTypes": { "User": {} },
//! #     "actions": { "View": { "appliesTo": {
//! #         "principalTypes": ["User"], "resourceTypes": ["User"]
//! #     } } }
//! # } }"#;
//! # let alice = make_entity_uid("MyApp", "User", "alice")?;
//! # tracing::info!("not a decision");
//! # PolicyStore::from_text("permit (principal, action, resource);", schema)?.is_authorized(
//! #     &Entities::empty(), alice.clone(), make_action_uid("MyApp", "View")?, alice, Context::empty());
//! # let logged = std::fs::read_to_string(&audit_log)?;
//! # assert_eq!(logged.lines().count(), 1, "{logged}");
//! # assert!(logged.contains("allow") && logged.contains("alice"), "{logged}");
//! # Ok(())
//! # }
//! ```
//!
//! # Example: route audit to Iggy (or Kafka, etc.)
//!
//! Application implements its own `tracing_subscriber::Layer` whose
//! `on_event` filters on `axess::authz::decision` and forwards to the
//! desired transport. axess does not ship transport-specific code;
//! consumers pick the crate that fits their stack.

/// Target string used by all axess Cedar-decision events.
///
/// Prefer `DECISION_TARGET` over re-typing the literal so consumers stay
/// aligned with future axess naming.
pub const DECISION_TARGET: &str = "axess::authz::decision";

/// Emit the decision event for a request that was denied before Cedar was
/// asked, so the audit trail has a denial for it.
///
/// A malformed action or resource and a provider that refuses the request
/// end in a denial that never reaches the policy evaluator, which is where
/// the ordinary decision event is emitted. Each of those sites calls this
/// helper so the event has the same target and the same `decision = "deny"`
/// field, with `reason` naming the early exit. Strings that are not known at
/// the exit (no resource UID could be built yet) are passed as an empty
/// string.
pub fn emit_early_deny(principal: &str, action: &str, resource: &str, reason: &str) {
    tracing::info!(
        target: DECISION_TARGET,
        principal = %principal,
        action = %action,
        resource = %resource,
        decision = "deny",
        reason = %reason,
    );
}

/// Emit the decision event for a check that could not be made, with
/// `decision = "undecided"` and `reason` naming what did not answer: a count
/// of denials then counts denials. Strings that are not known are passed as
/// for [`emit_early_deny`].
pub fn emit_undecided(principal: &str, action: &str, resource: &str, reason: &str) {
    tracing::info!(
        target: DECISION_TARGET,
        principal = %principal,
        action = %action,
        resource = %resource,
        decision = "undecided",
        reason = %reason,
    );
}

/// Returns true if `metadata` describes an axess authorization-decision
/// event. Use as a custom filter:
///
/// ```
/// use axess_core::authz::audit::{emit_early_deny, is_decision_event};
/// use tracing_subscriber::{filter::filter_fn, prelude::*};
/// # // A layer that counts what the filter lets through, in place of the
/// # // one that writes the audit rows.
/// # #[derive(Clone, Default)]
/// # struct Counted(std::sync::Arc<std::sync::atomic::AtomicUsize>);
/// # impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Counted {
/// #     fn on_event(&self, _: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
/// #         self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
/// #     }
/// # }
/// # let audit_layer = Counted::default();
/// # let counted = audit_layer.clone();
///
/// let audit_only = filter_fn(|event| is_decision_event(event));
/// let subscriber = tracing_subscriber::registry().with(audit_layer.with_filter(audit_only));
/// # tracing::subscriber::with_default(subscriber, || {
/// #     tracing::info!("not a decision");
/// #     emit_early_deny("alice", "View", "report", "entity_provider_error");
/// # });
/// # assert_eq!(counted.0.load(std::sync::atomic::Ordering::SeqCst), 1);
/// ```
pub fn is_decision_event(metadata: &tracing::Metadata<'_>) -> bool {
    metadata.target() == DECISION_TARGET
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::subscriber::with_default;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::{Layer, Registry};

    /// The filter the module docs build routes decision events and nothing
    /// else.
    #[test]
    fn the_documented_filter_passes_decision_events_only() {
        let filter = tracing_subscriber::filter::Targets::new()
            .with_target(DECISION_TARGET, tracing::Level::INFO);
        assert!(filter.would_enable(DECISION_TARGET, &tracing::Level::INFO));
        assert!(!filter.would_enable("app", &tracing::Level::INFO));
    }

    /// Capture the bool result of `is_decision_event` for any event that
    /// fires while the layer is installed. We use this instead of building
    /// a `tracing::Metadata` directly (the upstream type is marked
    /// non-exhaustive and cannot be constructed externally).
    struct CaptureLayer {
        recorded: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
    }

    impl<S> Layer<S> for CaptureLayer
    where
        S: tracing::Subscriber + for<'lookup> tracing_subscriber::registry::LookupSpan<'lookup>,
    {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            // Query `ctx` for span context as a sanity touch; the test
            // subscribers below run events at the root, so this always
            // returns `false`, but observing the value pins the read so
            // a future regression that re-routes events through a span
            // would surface as a test failure here rather than silently.
            assert!(ctx.event_span(event).is_none());
            self.recorded
                .lock()
                .unwrap()
                .push(is_decision_event(event.metadata()));
        }
    }

    #[test]
    fn matches_event_with_decision_target() {
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let layer = CaptureLayer {
            recorded: recorded.clone(),
        };
        let subscriber = Registry::default().with(layer);
        with_default(subscriber, || {
            tracing::event!(target: "axess::authz::decision", tracing::Level::INFO, "decision");
        });
        assert_eq!(recorded.lock().unwrap().as_slice(), &[true]);
    }

    #[test]
    fn does_not_match_event_with_other_target() {
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let layer = CaptureLayer {
            recorded: recorded.clone(),
        };
        let subscriber = Registry::default().with(layer);
        with_default(subscriber, || {
            tracing::event!(target: "some::other::target", tracing::Level::INFO, "other");
        });
        assert_eq!(recorded.lock().unwrap().as_slice(), &[false]);
    }

    /// An early denial reaches a subscriber on the decision target.
    #[test]
    fn an_early_deny_is_a_decision_event() {
        let recorded = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let layer = CaptureLayer {
            recorded: recorded.clone(),
        };
        let subscriber = Registry::default().with(layer);
        with_default(subscriber, || {
            emit_early_deny(
                "App::User::\"u\"",
                "App::Action::\"A\"",
                "",
                "invalid_resource",
            );
        });
        assert_eq!(recorded.lock().unwrap().as_slice(), &[true]);
    }
}
