//! A rate limiter's key is its constructor, so where it attaches is checked
//! by the compiler; the login limit sits in a login handler's last argument;
//! and a device-key origin function answers a typed origin. Each case's
//! recorded text is in `tests/ui/*.stderr`. A case that builds a limiter
//! builds it on `axess::testing::MockClock`, so it runs with the `testing`
//! feature.

#[cfg(test)]
fn cases() -> trybuild::TestCases {
    trybuild::TestCases::new()
}

/// The key forms a value carried are gone: the key enum, the layer and its
/// service, the extensions, the login injector, the configuration's key and
/// shared-bucket settings and its public fields, `new` and `Default`.
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_limiter_s_key_is_its_constructor() {
    let t = cases();
    t.compile_fail("tests/ui/removed_limiter_names.rs");
    #[cfg(feature = "testing")]
    t.compile_fail("tests/ui/limiter_config_holds_no_key.rs");
    #[cfg(feature = "testing")]
    t.pass("tests/ui/limiter_config_reads_its_numbers.rs");
}

/// A limiter attaches only where its key can be read, a strict limiter only
/// inside a gate that proves a principal, and no marker has a value outside
/// axess.
#[cfg(feature = "testing")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_limiter_attaches_where_its_key_is_read() {
    let t = cases();
    // The recorded text lists every key a limiter takes, and the keys of
    // the sealed levels exist only with their features.
    #[cfg(all(feature = "service-secret", feature = "bearer"))]
    t.compile_fail("tests/ui/limiter_attaches_where_its_key_is_read.rs");
    t.compile_fail("tests/ui/strict_limiter_behind_a_screening_gate.rs");
    t.compile_fail("tests/ui/limit_key_markers.rs");
    t.compile_fail("tests/ui/custom_key_reads_by_level.rs");
    t.pass("tests/ui/limiters_attach_under_a_unix_edge.rs");
    t.pass("tests/ui/limit_keys_inside_a_gate.rs");
    t.pass("tests/ui/custom_key_reads_what_its_level_holds.rs");
}

/// A limiter keyed on the caller a sealed level's check proves attaches at
/// that level alone, and never inside a session gate.
#[cfg(all(feature = "service-secret", feature = "bearer", feature = "testing"))]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_sealed_level_s_limiter_attaches_at_its_level() {
    let t = cases();
    t.compile_fail("tests/ui/sealed_level_limiters_attach_at_their_level.rs");
}

/// An authorization gate whose resource is a path placeholder keeps that
/// kind with a limiter inside it.
#[cfg(all(feature = "authz", feature = "testing"))]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_placeholder_gate_with_a_limiter_is_still_a_placeholder_gate() {
    let t = cases();
    t.compile_fail("tests/ui/placeholder_gate_with_a_limiter.rs");
}

/// The login limit sits in a login handler's last argument, routed with
/// `limit_logins`, over a form that names its identifier and its fold.
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn the_login_limit_sits_in_the_login_handler() {
    let t = cases();
    t.compile_fail("tests/ui/login_ctx_named.rs");
    // The recorded text lists every key a limiter takes, and the keys of
    // the sealed levels exist only with their features.
    #[cfg(all(feature = "service-secret", feature = "bearer", feature = "testing"))]
    t.compile_fail("tests/ui/login_limit_attaches_to_a_login_handler.rs");
    t.compile_fail("tests/ui/login_forms_name_their_identifier.rs");
    #[cfg(feature = "testing")]
    t.compile_fail("tests/ui/login_constructors_take_a_body_bound.rs");
    #[cfg(feature = "testing")]
    t.pass("tests/ui/login_handlers_take_the_limit.rs");
}

/// A device-key origin function answers a `KeyOrigin`, which only a
/// `RequestHost` makes.
#[cfg(feature = "device-keys")]
#[test]
#[cfg_attr(
    miri,
    ignore = "trybuild runs cargo and the compiler as child processes, which Miri's isolation refuses"
)]
fn a_device_key_origin_is_a_normalised_host() {
    let t = cases();
    t.compile_fail("tests/ui/key_origin_is_typed.rs");
    t.pass("tests/ui/key_origin_from_the_request_host.rs");
}
