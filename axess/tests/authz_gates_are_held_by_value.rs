//! What a `require_authz!` gate decides with is held by value: the gates
//! handle, `AuthzGates`, which the gate is built from and holds. A gate
//! without its handle does not compile, the handle is no layer that a gate
//! would read from the request, and it has one way in, `AuthzGates::new`,
//! where a policy store that reads `context` is refused without a context
//! provider. This holds the compiler to refusing each other form, by its
//! recorded text (`tests/ui/*.stderr`).
//!
//! The resource a gate names has one form in, too: `Type:{name}` or
//! `Type:literal`, which `ResourceTemplate::checked` holds, in
//! `require_authz!` and written by hand; a placeholder attaches only where
//! `route_gate!` checks it against the route's path; and the hooks a gate
//! calls take the session read only.

/// A gate is built from its handle: the 0.20 form, the namespace first and
/// a validator last, which found what it decided with in the request and
/// answered 500 without it, does not compile, and neither does a string in
/// the handle's place.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_gate_without_its_handle_does_not_compile() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/require_authz_in_the_0_20_form.rs");
    cases.compile_fail("tests/ui/require_authz_with_a_string_for_its_handle.rs");
}

/// The handle is no layer, and cannot be written out by its parts.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_handle_is_built_by_new_alone_and_is_no_layer() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/authz_gates_is_not_a_layer.rs");
    cases.compile_fail("tests/ui/authz_gates_without_new.rs");
}

/// A resource id is one path value taken whole, or a literal. The
/// templates that joined values into an id (two placeholders, text around
/// one, a session placeholder), and those that name no resource (an empty
/// or unclosed brace, an empty id, a type that is a placeholder or no Cedar
/// name), are refused where `require_authz!` or `ResourceTemplate::checked`
/// is written, each with the shape a resource takes; and a template whose
/// kind is not the one its type says is refused too.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_resource_template_that_joins_values_does_not_compile() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/authz_resource_template_joins_values.rs");
    cases.compile_fail("tests/ui/resource_template_kind_mismatch.rs");
}

/// `route_gate!` checks each arm's placeholder against the route's path,
/// reading a doubled brace as the literal brace the router reads, and reads
/// the authorization gate as the macro call itself, written by one of its
/// own paths.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn route_gate_checks_each_placeholder_against_the_path() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/route_gate_placeholder_not_in_the_path.rs");
    cases.compile_fail("tests/ui/route_gate_escaped_brace_is_no_parameter.rs");
    cases.compile_fail("tests/ui/route_gate_arm_gate_is_a_variable.rs");
    cases.compile_fail("tests/ui/route_gate_through_another_path.rs");
}

/// The entity provider's hooks take the session read only.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_entity_provider_takes_the_session_read_only() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/entity_provider_takes_the_session_read_only.rs");
}

/// The context provider is handed the session read only too, through the
/// request it is given.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_context_provider_takes_the_session_read_only() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/context_provider_takes_the_session_read_only.rs");
}

/// A policy store's set changes only by a reload, which refuses a set that
/// reads `context` while a gates handle without a context provider holds
/// the store. Adopting a set is crate-private: a store's `adopt` cannot be
/// called from outside axess, and `PolicyEvaluator` has no `adopt` to
/// implement.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_policy_set_is_adopted_only_by_a_reload() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/policy_store_adopt_outside_axess.rs");
}

/// Whether an evaluator is a policy store is asked by axess and answered by
/// the store alone. The question takes a type that code outside axess can
/// neither name nor make: such code cannot ask it of a store, and an
/// evaluator of its own cannot answer it, so a reload treats no evaluator
/// but a `PolicyStore` as one.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn whether_an_evaluator_is_a_policy_store_is_sealed_outside_axess() {
    let cases = trybuild::TestCases::new();
    cases.compile_fail("tests/ui/policy_store_seal_outside_axess.rs");
}
