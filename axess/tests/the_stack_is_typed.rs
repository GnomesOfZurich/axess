//! The stack's types hold the compiler to what is outside a router: a gate
//! attaches only where its level is known, a value the edge writes is read
//! only under an edge that writes it and never from the request's
//! extensions, the stack's state is built only by the stack, and a stacked
//! router is served only through its edge. Each case's recorded text is in
//! `tests/ui/*.stderr`.

#[cfg(test)]
fn cases() -> trybuild::TestCases {
    trybuild::TestCases::new()
}

/// A gate is attached with `.gate(..)` to a router of the stack's state,
/// never to a `Router<()>`, and never as a tower layer; the method that
/// turns a gate into a layer is out of reach.
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_gate_attaches_only_where_its_level_is_known() {
    let t = cases();
    t.compile_fail("tests/ui/gate_on_an_unstacked_router.rs");
    t.compile_fail("tests/ui/gate_is_not_a_layer.rs");
    t.compile_fail("tests/ui/gate_on_a_handler_of_an_unstacked_router.rs");
    t.pass("tests/ui/gates_on_routers_and_handlers_resolve.rs");
}

/// The client address is read under the stack alone, the edge's peer type
/// fixes where it comes from, and the live source has no unknown while the
/// stored one keeps it.
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_client_address_is_read_under_the_stack_alone() {
    let t = cases();
    t.compile_fail("tests/ui/client_address_outside_the_stack.rs");
    t.compile_fail("tests/ui/unix_peer_is_no_ip_peer.rs");
    t.compile_fail("tests/ui/the_live_source_has_no_unknown.rs");
    t.pass("tests/ui/stored_ip_source_keeps_unknown.rs");
}

/// The stack's state is built by the stack, and its routers are served
/// through the edge alone.
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_stack_s_state_is_the_stack_s_own() {
    let t = cases();
    t.compile_fail("tests/ui/stacked_built_by_hand.rs");
    t.compile_fail("tests/ui/stacked_written_out.rs");
    t.compile_fail("tests/ui/stacked_router_is_not_served.rs");
}

/// The names that moved off the request extensions are gone, the edge's
/// values cannot be read from the map, and the request id and the trace
/// context are read only under an edge that carries them, outside the edge
/// slot.
#[cfg(all(feature = "request-id", feature = "trace-context"))]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_edge_s_values_are_extractors_of_the_edges_that_write_them() {
    let t = cases();
    t.compile_fail("tests/ui/removed_edge_names.rs");
    t.compile_fail("tests/ui/edge_values_are_not_map_values.rs");
    t.compile_fail("tests/ui/edge_values_without_their_config.rs");
    t.compile_fail("tests/ui/edge_slot_reads_the_bare_edge.rs");
}

/// The client certificate chain is read only under an edge with one
/// source, never from the request's extensions, and reaches its readers
/// under either.
#[cfg(feature = "mtls")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_certificate_chain_is_read_under_an_edge_with_a_source() {
    let t = cases();
    t.compile_fail("tests/ui/certificates_need_a_source.rs");
    t.compile_fail("tests/ui/removed_certificate_chain.rs");
    t.compile_fail("tests/ui/certificate_chain_is_not_a_map_value.rs");
    t.pass("tests/ui/certificates_reach_their_readers.rs");
}

/// The session is read only inside a session assembly, and written only
/// where CSRF has run or was opted out of by name: not in a `Router<()>`,
/// not under a sessionless router or the edge slot, not by axum's own
/// middleware, and not by a gate in the guarded slot, which reads it
/// through `ReadOnlySession`.
#[cfg(feature = "memory")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_session_is_read_inside_the_sessions_and_written_where_csrf_has_run() {
    let t = cases();
    t.compile_fail("tests/ui/auth_session_outside_the_stack.rs");
    t.compile_fail("tests/ui/auth_session_without_a_session.rs");
    t.compile_fail("tests/ui/session_gate_outside_the_session.rs");
    t.compile_fail("tests/ui/auth_session_in_plain_middleware.rs");
    t.compile_fail("tests/ui/read_only_session_before_csrf.rs");
    t.compile_fail("tests/ui/guarded_steps_out_of_order.rs");
}

/// A predicate gate hands its test the session read-only, so a test that
/// writes the session builds no gate, on a route or in the guarded slot
/// before CSRF; and a gate axess decides on the session attaches only
/// inside the session.
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_session_gates_read_the_session_read_only_inside_it() {
    let t = cases();
    t.compile_fail("tests/ui/predicate_gate_reads_the_session_read_only.rs");
    t.compile_fail("tests/ui/auth_gates_attach_where_the_session_is.rs");
}

/// A gate whose resource id is a path placeholder attaches only where its
/// route's path is checked: not on a router, a method router or a handler
/// with `.gate(..)`, and not in an assembly's slot.
#[cfg(feature = "authz")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_placeholder_gate_attaches_only_where_its_path_is_checked() {
    let t = cases();
    t.compile_fail("tests/ui/placeholder_gate_where_the_path_is_unknown.rs");
    t.compile_fail("tests/ui/placeholder_gate_in_a_slot.rs");
    t.compile_fail("tests/ui/placeholder_gate_on_a_handler.rs");
}

/// The CSRF token and its issuer are read only inside CSRF, never from the
/// request's extensions, and the issuer is held across an `.await`; the
/// names they replace are gone, and the sink that records no ending is
/// built by name alone.
#[cfg(feature = "memory")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_csrf_values_are_extractors_of_the_guarded_routes() {
    let t = cases();
    t.compile_fail("tests/ui/csrf_token_outside_csrf.rs");
    t.compile_fail("tests/ui/csrf_values_are_not_map_values.rs");
    t.compile_fail("tests/ui/removed_session_names.rs");
    t.compile_fail("tests/ui/unrecorded_session_ends_has_one_constructor.rs");
    t.pass("tests/ui/csrf_issuer_held_across_an_await.rs");
}

/// A request's audit is the `RequestAudit` its extractor builds:
/// `AuditContext` is the stored record, which the service does not take for
/// a request's handle, no handler takes as an argument, and the event
/// builder replays only by name.
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_request_s_audit_is_its_request_audit() {
    let t = cases();
    t.compile_fail("tests/ui/audit_context_is_the_stored_record.rs");
}

/// The principals are read under the routes of a session assembly alone,
/// which holds them by value: never from the request's extensions, never
/// without the session step, and a step that reads the client certificate
/// chain only under an edge with a certificate source. The request's audit
/// record is read under the stack's state alone.
#[cfg(feature = "testing")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_principals_are_read_under_a_session_assembly() {
    let t = cases();
    t.compile_fail("tests/ui/principals_outside_the_stack.rs");
    t.compile_fail("tests/ui/principals_are_not_map_values.rs");
    t.compile_fail("tests/ui/session_principals_need_the_session_step.rs");
    #[cfg(feature = "mtls")]
    t.compile_fail("tests/ui/certificate_steps_need_a_source.rs");
}

/// Each sealed level reads the caller its check proves, under that level
/// alone and never from the request's extensions, and the workload level
/// has no person to read; the 0.20 layers and the values they inserted are
/// gone.
#[cfg(all(feature = "service-secret", feature = "bearer", feature = "testing"))]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_sealed_levels_read_the_callers_their_checks_prove() {
    let t = cases();
    t.compile_fail("tests/ui/sealed_values_outside_their_levels.rs");
    t.compile_fail("tests/ui/sealed_values_are_not_map_values.rs");
    t.compile_fail("tests/ui/removed_sealed_names.rs");
    t.pass("tests/ui/sealed_levels_read_their_callers.rs");
}

/// The device-key routes are mounted by a session assembly alone, with a
/// rate limiter in front of them unless their mount says by name that they
/// have none, and only over sessions with a device resolver: the key service
/// hands out no router, and `Sessions` takes no key service.
#[cfg(all(feature = "device-keys", feature = "memory"))]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_device_keys_mount_through_a_session_assembly_with_their_limiter() {
    let t = cases();
    t.compile_fail("tests/ui/key_routes_mounted_by_hand.rs");
    t.compile_fail("tests/ui/key_routes_without_a_limiter.rs");
    t.compile_fail("tests/ui/limited_key_routes_written_out.rs");
    t.compile_fail("tests/ui/device_keys_need_a_device_resolver.rs");
    t.pass("tests/ui/device_keys_mount_through_either_assembly.rs");
}

/// A device resolver reads what the session layer hands it in the context
/// it builds: the values the layer used to leave in the request's
/// extensions are gone, the check of the keys a request proved is the
/// layer's own, and a handler, which holds no such context, cannot call a
/// resolver on the request it holds.
#[cfg(feature = "device")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_device_is_resolved_from_the_context_the_session_layer_builds() {
    let t = cases();
    t.compile_fail("tests/ui/removed_device_names.rs");
    t.compile_fail("tests/ui/device_resolved_from_a_handler.rs");
}
