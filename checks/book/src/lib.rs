//! The Rust blocks of the book, compiled and run.
//!
//! The chapters below are the documentation of the modules of this crate
//! while its doctests build, so `cargo test -p axess-check-book --doc`
//! compiles every Rust block of `docs/` against the facade an application
//! depends on, and runs each that is not `no_run`. A failure names the
//! chapter as a module and the line of the block's fence in its file.
//!
//! A block shows what a reader writes. What it leaves out stands in lines
//! the book hides (`# ` at the start of a line), and what several blocks
//! leave out stands in [`setup`]. A block that lists a type or a trait of
//! the library ends in one of [`same_struct!`] and [`same_enum!`], or in a
//! function of its own, that holds the listing to the library's item.
//!
//! `scripts/check-uncompiled-examples.sh` refuses a chapter with a Rust
//! block that is not listed here, and a block marked `ignore` with no
//! reason above it.

#![forbid(unsafe_code)]

pub mod setup;

/// Holds a struct a chapter lists to the library's struct: every field the
/// listing names is a public field of the library's, of the same type.
///
/// With `=>` the listing is the whole struct: a field the library has and
/// the listing leaves out does not compile either. With `=> .. ` before the
/// name the listing is part of it, for a struct with private fields or one
/// whose rest the chapter names in words.
///
/// ```
/// use std::ops::Range;
///
/// mod listed {
///     pub struct Range {
///         pub start: u8,
///         pub end: u8,
///     }
/// }
/// axess_check_book::same_struct!(Range<u8> => listed::Range { start, end });
/// ```
#[macro_export]
macro_rules! same_struct {
    ($library:ty => .. $listed:path { $($field:ident),+ $(,)? }) => {
        const _: fn($library) -> $listed = |real| {
            $listed { $($field: real.$field),+ }
        };
    };
    ($library:ty => $listed:path { $($field:ident),+ $(,)? }) => {
        const _: fn($library) -> $listed = |real| {
            type Library = $library;
            let Library { $($field),+ } = real;
            $listed { $($field),+ }
        };
    };
}

/// Holds an enum a chapter lists to the library's enum: the same variants,
/// with the same fields of the same types, none left out on either side.
///
/// A variant is written as a pattern, which is the expression that builds
/// the listed one as well.
///
/// ```
/// mod listed {
///     pub enum Bound {
///         Included(u8),
///         Excluded(u8),
///         Unbounded,
///     }
/// }
/// axess_check_book::same_enum!(std::ops::Bound<u8> => listed::Bound {
///     Included(value),
///     Excluded(value),
///     Unbounded,
/// });
/// ```
#[macro_export]
macro_rules! same_enum {
    ($library:ty => $listed:ident $(:: $rest:ident)* {
        $($variant:ident $(($($item:ident),+ $(,)?))? $({ $($field:ident),+ $(,)? })?),+ $(,)?
    }) => {
        const _: fn($library) -> $listed $(:: $rest)* = |real| {
            type Library = $library;
            type Listed = $listed $(:: $rest)*;
            match real {
                $(Library::$variant $(($($item),+))? $({ $($field),+ })? =>
                    Listed::$variant $(($($item),+))? $({ $($field),+ })?,)+
            }
        };
    };
}

#[cfg(doctest)]
mod authentication {
    #[doc = include_str!("../../../docs/authentication/factors.md")]
    mod factors {}
    #[doc = include_str!("../../../docs/authentication/live-provider-reload.md")]
    mod live_provider_reload {}
    #[doc = include_str!("../../../docs/authentication/principal.md")]
    mod principal {}
    #[doc = include_str!("../../../docs/authentication/refresh-tokens.md")]
    mod refresh_tokens {}
    #[doc = include_str!("../../../docs/authentication/scope.md")]
    mod scope {}
    #[doc = include_str!("../../../docs/authentication/session-state-machine.md")]
    mod session_state_machine {}
}

#[cfg(doctest)]
mod authorization {
    #[doc = include_str!("../../../docs/authorization/cedar-fundamentals.md")]
    mod cedar_fundamentals {}
    #[doc = include_str!("../../../docs/authorization/cedar-providers.md")]
    mod cedar_providers {}
    #[doc = include_str!("../../../docs/authorization/live-policy-reload.md")]
    mod live_policy_reload {}
}

#[cfg(doctest)]
mod factors {
    #[doc = include_str!("../../../docs/factors/fapi.md")]
    mod fapi {}
    #[doc = include_str!("../../../docs/factors/fido2.md")]
    mod fido2 {}
    #[doc = include_str!("../../../docs/factors/ldap.md")]
    mod ldap {}
    #[doc = include_str!("../../../docs/factors/local-idp.md")]
    mod local_idp {}
    #[doc = include_str!("../../../docs/factors/oauth.md")]
    mod oauth {}
    #[doc = include_str!("../../../docs/factors/password-totp.md")]
    mod password_totp {}
}

#[cfg(doctest)]
mod identity {
    #[doc = include_str!("../../../docs/identity/delegated-obo.md")]
    mod delegated_obo {}
    #[doc = include_str!("../../../docs/identity/device.md")]
    mod device {}
    #[doc = include_str!("../../../docs/identity/store.md")]
    mod store {}
    #[doc = include_str!("../../../docs/identity/tenancy.md")]
    mod tenancy {}
}

#[cfg(doctest)]
mod intro {
    #[doc = include_str!("../../../docs/intro/architecture.md")]
    mod architecture {}
    #[doc = include_str!("../../../docs/intro/getting-started.md")]
    mod getting_started {}
    #[doc = include_str!("../../../docs/intro/stack.md")]
    mod stack {}
}

#[cfg(doctest)]
mod production {
    #[doc = include_str!("../../../docs/production/audit-pipeline.md")]
    mod audit_pipeline {}
    #[doc = include_str!("../../../docs/production/mtls.md")]
    mod mtls {}
    #[doc = include_str!("../../../docs/production/observability.md")]
    mod observability {}
    #[doc = include_str!("../../../docs/production/operations.md")]
    mod operations {}
    #[doc = include_str!("../../../docs/production/rate-limiting.md")]
    mod rate_limiting {}
    #[doc = include_str!("../../../docs/production/security-posture.md")]
    mod security_posture {}
    #[doc = include_str!("../../../docs/production/strict-profile.md")]
    mod strict_profile {}
}

#[cfg(doctest)]
mod project {
    #[doc = include_str!("../../../docs/project/contributing.md")]
    mod contributing {}
}

#[cfg(doctest)]
mod sessions {
    #[doc = include_str!("../../../docs/sessions/backends.md")]
    mod backends {}
    #[doc = include_str!("../../../docs/sessions/device-bound-sessions.md")]
    mod device_bound_sessions {}
    #[doc = include_str!("../../../docs/sessions/lifecycle.md")]
    mod lifecycle {}
    #[doc = include_str!("../../../docs/sessions/migration.md")]
    mod migration {}
    #[doc = include_str!("../../../docs/sessions/security.md")]
    mod security {}
}

#[cfg(doctest)]
mod workload_identity {
    #[doc = include_str!("../../../docs/workload-identity/aws.md")]
    mod aws {}
    #[doc = include_str!("../../../docs/workload-identity/azure.md")]
    mod azure {}
    #[doc = include_str!("../../../docs/workload-identity/cloud-sts.md")]
    mod cloud_sts {}
    #[doc = include_str!("../../../docs/workload-identity/federation.md")]
    mod federation {}
    #[doc = include_str!("../../../docs/workload-identity/jwt-svid.md")]
    mod jwt_svid {}
    #[doc = include_str!("../../../docs/workload-identity/mtls-svid.md")]
    mod mtls_svid {}
    #[doc = include_str!("../../../docs/workload-identity/outbound-mtls.md")]
    mod outbound_mtls {}
    #[doc = include_str!("../../../docs/workload-identity/outbound-oauth.md")]
    mod outbound_oauth {}
    #[doc = include_str!("../../../docs/workload-identity/shared-secrets.md")]
    mod shared_secrets {}
    #[doc = include_str!("../../../docs/workload-identity/spire.md")]
    mod spire {}
}
