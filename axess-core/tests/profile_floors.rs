//! What a security profile holds beyond the service builder's own settings:
//! the CSRF allow-list takes origins and nothing that only reduces to one; a
//! service built under `Strict` holds the profile's lockout attempts and
//! throttle delays on every policy its store gives it, at run time, unless a
//! setting is waived by name; and the refresh configuration, a lockout
//! policy and a step-up policy are each tightened to the profile's values.

use axess_core::middleware::csrf::CsrfConfig;
use axess_core::profile::{ProfileError, SecurityProfile};

// ── The CSRF allow-list takes origins only ───────────────────────────────────

/// An entry that names a username or a password, a path, a query or a
/// fragment is not the origin it reduces to, and is refused by name. The
/// userinfo case is the sharp one: the entry reads as the application's own
/// host and is the origin of another.
#[test]
fn strict_csrf_refuses_an_entry_that_only_reduces_to_an_origin() {
    for profile in [SecurityProfile::Strict, SecurityProfile::Standard] {
        for entry in [
            "https://app.example@evil.example",
            "https://user:secret@app.example",
            "https://:secret@app.example",
            "https://app.example/login",
            "https://app.example/?",
            "https://app.example?next=1",
            "https://app.example#top",
            "https://app.example#",
        ] {
            let refused = profile
                .values()
                .csrf_config(CsrfConfig::new([7; 32]), &["https://app.example", entry]);
            assert_eq!(
                refused.err(),
                Some(ProfileError::CsrfOriginInvalid(entry.to_owned())),
                "{profile:?} took {entry}"
            );
        }
    }
}

/// What the comparison folds is still folded: case, the default port and
/// the empty path a URL parser adds.
#[test]
fn strict_csrf_still_folds_case_and_the_default_port() {
    let applied = SecurityProfile::Strict
        .values()
        .csrf_config(
            CsrfConfig::new([7; 32]),
            &[
                "HTTPS://App.Example:443",
                "https://other.example/",
                "http://local.example:8080",
            ],
        )
        .expect("origins");
    let origins: Vec<String> = applied
        .allowed_origins()
        .iter()
        .map(|origin| origin.to_string())
        .collect();
    assert_eq!(
        origins,
        [
            "https://app.example",
            "https://other.example",
            "http://local.example:8080"
        ]
    );
}

// ── The service holds the lockout at run time ────────────────────────────────

#[cfg(feature = "testing")]
mod held_at_run_time {
    use axess_clock::testing::MockClock;
    use axess_core::authn::AuditContext;
    use axess_core::authn::RequestAudit;
    use axess_core::authn::event::IpSource as Source;
    use axess_core::authn::factor::{FactorCredential, ZeroizedString};
    use axess_core::authn::service::{
        AuthnService, AuthnServiceBuilder, FactorOutcome, LoginOutcome, RequestAuthnService,
    };
    use axess_core::authn::types::{LockoutPolicy, Throttle};
    use axess_core::blocking::KdfExecutor;
    use axess_core::profile::SecurityProfile;
    use axess_core::testing::fixtures as common;
    use axess_core::testing::mock_authn::{MockFactorStore, MockIdentityStore};
    use axess_core::testing::test_session;
    use axess_testing::mock_tracing::TracingCapture;
    use common::{password_config, password_method, test_tenant, test_user, uid, user_scope};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    pub(super) type Builder = AuthnServiceBuilder<MockIdentityStore, MockFactorStore>;
    pub(super) type Request = RequestAuthnService<MockIdentityStore, MockFactorStore>;

    const ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));

    /// A plain builder whose store gives `policy`, on a clock the test
    /// moves.
    pub(super) fn plain(policy: LockoutPolicy, clock: &MockClock) -> Builder {
        let identity = MockIdentityStore::new()
            .with_clock(clock.clone())
            .with_tenant(test_tenant())
            .with_user(test_user("u1", "alice"))
            .with_lockout_policy(policy);
        let factors = MockFactorStore::new()
            .with_factor(user_scope(), password_config("Sample2+"))
            .with_method(&uid("u1"), password_method());
        AuthnService::builder(identity, factors)
            .with_clock(clock.clone())
            .with_kdf_executor(std::sync::Arc::new(KdfExecutor::inline()))
    }

    /// `builder` put under the strict profile.
    pub(super) fn strict(builder: Builder) -> Builder {
        SecurityProfile::Strict
            .values()
            .authn_service_builder(builder)
    }

    /// A request from one resolved address.
    pub(super) fn request(service: &AuthnService<MockIdentityStore, MockFactorStore>) -> Request {
        service.with_audit_context(RequestAudit::for_test(AuditContext {
            ip_address: Some(ADDRESS),
            ip_source: Source::Peer,
            ..AuditContext::default()
        }))
    }

    /// A fresh login that guesses a wrong password.
    pub(super) async fn wrong(request: &Request) -> FactorOutcome {
        let session = test_session();
        let begun = request
            .begin_login("alice", "default", &session)
            .await
            .unwrap();
        assert!(
            matches!(begun, LoginOutcome::FactorRequired(_)),
            "begin_login: {begun:?}"
        );
        request
            .verify_factor(
                &FactorCredential::Password(ZeroizedString::new("wrong")),
                &session,
            )
            .await
            .unwrap()
    }

    pub(super) fn throttled_for(outcome: &FactorOutcome) -> Option<Duration> {
        match outcome {
            FactorOutcome::Throttled { retry_after } => Some(*retry_after),
            _ => None,
        }
    }

    pub(super) fn advance(clock: &MockClock, delay: Duration) {
        let secs = i64::try_from(delay.as_secs()).expect("a short delay");
        clock.advance(axess_clock::SignedDuration::seconds(secs));
    }

    /// A store that allows ten failures is held to the profile's five: the
    /// fifth wrong guess locks the account.
    #[tokio::test]
    async fn strict_locks_at_its_attempts_whatever_the_store_allows() {
        let clock = common::test_clock();
        let lenient = LockoutPolicy {
            max_attempts: 10,
            ..LockoutPolicy::default()
        };
        let service = strict(plain(lenient, &clock)).build();
        let request = request(&service);
        for wait in [2, 4, 8, 16] {
            assert!(matches!(
                wrong(&request).await,
                FactorOutcome::InvalidCredential
            ));
            advance(&clock, Duration::from_secs(wait));
        }
        let fifth = wrong(&request).await;
        assert!(
            matches!(fifth, FactorOutcome::Locked { .. }),
            "the fifth failure under the strict profile: {fifth:?}"
        );
    }

    /// A store's delays shorter than the profile's are served at the
    /// profile's: two seconds after the first failure, doubling from there
    /// past a store cap of one second.
    #[tokio::test]
    async fn strict_lengthens_a_stores_shorter_throttle_delays() {
        let clock = common::test_clock();
        let quick = LockoutPolicy {
            throttle: Some(Throttle {
                first_delay: Duration::from_secs(1),
                max_delay: Duration::from_secs(1),
                ..Throttle::default()
            }),
            ..LockoutPolicy::default()
        };
        let service = strict(plain(quick, &clock)).build();
        let request = request(&service);
        wrong(&request).await;
        assert_eq!(
            throttled_for(&wrong(&request).await),
            Some(Duration::from_secs(2))
        );
        advance(&clock, Duration::from_secs(2));
        wrong(&request).await;
        assert_eq!(
            throttled_for(&wrong(&request).await),
            Some(Duration::from_secs(4)),
            "the doubling runs past the store's cap of one second"
        );
    }

    /// A store that turned the throttle off is given the profile's: a rapid
    /// second guess is refused for the profile's first delay.
    #[tokio::test]
    async fn strict_restores_a_throttle_a_store_turned_off() {
        let clock = common::test_clock();
        let service = strict(plain(LockoutPolicy::default().without_throttle(), &clock)).build();
        let request = request(&service);
        wrong(&request).await;
        let second = wrong(&request).await;
        assert_eq!(
            throttled_for(&second),
            Some(Duration::from_secs(2)),
            "a store's throttle: None under the strict profile: {second:?}"
        );
    }

    /// A store's policy looser than the profile is reported once per
    /// service at error level, naming the setting, and not per request.
    #[tokio::test]
    async fn a_looser_store_policy_is_reported_once_per_service() {
        let capture = TracingCapture::install();
        let clock = common::test_clock();
        let lenient = LockoutPolicy {
            max_attempts: 10,
            ..LockoutPolicy::default()
        };
        let service = strict(plain(lenient, &clock)).build();
        let request = request(&service);
        wrong(&request).await;
        advance(&clock, Duration::from_secs(2));
        wrong(&request).await;
        let errors: Vec<_> = capture
            .events()
            .into_iter()
            .filter(|e| e.level == tracing::Level::ERROR && e.message.contains("security profile"))
            .collect();
        assert_eq!(errors.len(), 1, "reported once: {errors:?}");
        assert!(
            errors[0].message.contains("lockout_max_attempts"),
            "the report names the setting: {}",
            errors[0].message
        );
    }

    /// A lockout value assigned tighter on the profile's values is the one
    /// the service holds: the third wrong guess locks, where the store and
    /// the profile allow five.
    #[tokio::test]
    async fn a_tighter_value_assigned_on_the_values_is_held_at_run_time() {
        let clock = common::test_clock();
        let mut p = SecurityProfile::Strict.values();
        p.lockout_max_attempts = 3;
        let service = p
            .authn_service_builder(plain(LockoutPolicy::default(), &clock))
            .build();
        let request = request(&service);
        for wait in [2, 4] {
            assert!(matches!(
                wrong(&request).await,
                FactorOutcome::InvalidCredential
            ));
            advance(&clock, Duration::from_secs(wait));
        }
        let third = wrong(&request).await;
        assert!(
            matches!(third, FactorOutcome::Locked { .. }),
            "the third failure with three attempts assigned: {third:?}"
        );
    }

    /// A value assigned looser on the profile's values does not lower the
    /// bar: a store that applies those values is served the profile's own
    /// first delay of two seconds.
    #[tokio::test]
    async fn a_looser_value_assigned_on_the_values_is_held_at_the_profiles() {
        let clock = common::test_clock();
        let mut p = SecurityProfile::Strict.values();
        p.lockout_throttle_first_delay = Duration::from_secs(1);
        let store = p.lockout_policy(LockoutPolicy::default());
        let service = p.authn_service_builder(plain(store, &clock)).build();
        let request = request(&service);
        wrong(&request).await;
        assert_eq!(
            throttled_for(&wrong(&request).await),
            Some(Duration::from_secs(2))
        );
    }

    /// A service under no profile serves the store's policy as it is.
    #[tokio::test]
    async fn a_service_under_no_profile_serves_the_stores_policy() {
        let clock = common::test_clock();
        let service = plain(LockoutPolicy::default().without_throttle(), &clock).build();
        let request = request(&service);
        for _ in 0..3 {
            assert!(matches!(
                wrong(&request).await,
                FactorOutcome::InvalidCredential
            ));
        }
    }
}

// ── The values a profile names for refresh, the lockout and step-up ──────────

mod values {
    use axess_core::authn::types::{CounterUnavailable, LockoutPolicy, Throttle, ThrottleKey};
    use axess_core::profile::{ProfileSetting, SecurityProfile};
    use axess_core::session::refresh::RefreshTokenConfig;
    use std::time::Duration;

    const LOCKOUT_SETTINGS: [ProfileSetting; 3] = [
        ProfileSetting::LockoutMaxAttempts,
        ProfileSetting::LockoutThrottleFirstDelay,
        ProfileSetting::LockoutThrottleMaxDelay,
    ];

    #[test]
    fn standard_restates_the_refresh_and_lockout_defaults() {
        let p = SecurityProfile::Standard.values();
        let refresh = RefreshTokenConfig::default();
        assert_eq!(p.refresh_reuse_grace, refresh.reuse_grace);
        assert_eq!(p.refresh_max_per_user, refresh.max_per_user);
        assert_eq!(p.refresh_rotation_required, refresh.rotation);
        let applied = p.refresh_config(RefreshTokenConfig::default());
        assert_eq!(applied.reuse_grace, refresh.reuse_grace);
        assert_eq!(applied.max_per_user, refresh.max_per_user);
        assert_eq!(applied.rotation, refresh.rotation);

        let lockout = LockoutPolicy::default();
        let throttle = Throttle::default();
        assert_eq!(p.lockout_max_attempts, lockout.max_attempts);
        assert_eq!(p.lockout_throttle_first_delay, throttle.first_delay);
        assert_eq!(p.lockout_throttle_max_delay, throttle.max_delay);
        let applied = p.lockout_policy(LockoutPolicy::default());
        assert_eq!(applied.max_attempts, lockout.max_attempts);
        assert_eq!(applied.throttle, lockout.throttle);
    }

    #[test]
    fn strict_tightens_the_reuse_grace_the_per_user_cap_and_rotation() {
        let p = SecurityProfile::Strict.values();
        assert_eq!(p.refresh_reuse_grace, Duration::ZERO);
        assert_eq!(p.refresh_max_per_user, 5);
        assert!(p.refresh_rotation_required);
        let loose = RefreshTokenConfig {
            reuse_grace: Duration::from_secs(5),
            max_per_user: 50,
            rotation: false,
            ..RefreshTokenConfig::default()
        };
        let applied = p.refresh_config(loose);
        assert_eq!(applied.reuse_grace, Duration::ZERO);
        assert_eq!(applied.max_per_user, 5);
        assert!(applied.rotation, "rotation is turned on");
        assert!(applied.validate().is_ok());
    }

    #[test]
    fn a_tighter_refresh_cap_set_before_the_profile_survives_it() {
        let own = RefreshTokenConfig {
            max_per_user: 2,
            ..RefreshTokenConfig::default()
        };
        let applied = SecurityProfile::Strict.values().refresh_config(own);
        assert_eq!(applied.max_per_user, 2);
        assert_eq!(
            SecurityProfile::Strict
                .values()
                .refresh_config(applied.clone())
                .max_per_user,
            2,
            "a second application changes nothing"
        );
    }

    #[test]
    fn strict_lockout_policy_lowers_attempts_and_lengthens_delays() {
        let p = SecurityProfile::Strict.values();
        assert_eq!(p.lockout_max_attempts, 5);
        assert_eq!(p.lockout_throttle_first_delay, Duration::from_secs(2));
        assert_eq!(p.lockout_throttle_max_delay, Duration::from_secs(300));
        let loose = LockoutPolicy {
            max_attempts: 10,
            duration: Some(Duration::from_secs(3600)),
            attempt_window: Duration::from_secs(7200),
            on_counter_unavailable: CounterUnavailable::Allow,
            throttle: Some(Throttle {
                first_delay: Duration::from_secs(1),
                max_delay: Duration::from_secs(10),
                key: ThrottleKey::Account,
            }),
        };
        let applied = p.lockout_policy(loose);
        assert_eq!(applied.max_attempts, 5);
        assert_eq!(
            applied.throttle,
            Some(Throttle {
                first_delay: Duration::from_secs(2),
                max_delay: Duration::from_secs(300),
                key: ThrottleKey::Account,
            }),
            "the delays are the profile's and the key is the policy's"
        );
        assert_eq!(applied.duration, Some(Duration::from_secs(3600)));
        assert_eq!(applied.attempt_window, Duration::from_secs(7200));
        assert_eq!(applied.on_counter_unavailable, CounterUnavailable::Allow);
    }

    #[test]
    fn strict_lockout_policy_restores_a_throttle_turned_off() {
        let applied = SecurityProfile::Strict
            .values()
            .lockout_policy(LockoutPolicy::default().without_throttle());
        assert_eq!(
            applied.throttle,
            Some(Throttle {
                first_delay: Duration::from_secs(2),
                max_delay: Duration::from_secs(300),
                ..Throttle::default()
            })
        );
    }

    #[test]
    fn a_tighter_lockout_set_before_the_profile_survives_it() {
        let tight = LockoutPolicy {
            max_attempts: 3,
            throttle: Some(Throttle {
                first_delay: Duration::from_secs(10),
                max_delay: Duration::from_secs(600),
                ..Throttle::default()
            }),
            ..LockoutPolicy::default()
        };
        let applied = SecurityProfile::Strict
            .values()
            .lockout_policy(tight.clone());
        assert_eq!(applied.max_attempts, 3);
        assert_eq!(applied.throttle, tight.throttle);
        // Zero attempts stands for the default of five, which the profile
        // holds: it is left as written.
        let zero = LockoutPolicy {
            max_attempts: 0,
            ..LockoutPolicy::default()
        };
        let applied = SecurityProfile::Strict.values().lockout_policy(zero);
        assert_eq!(applied.effective_max_attempts(), 5);
    }

    #[test]
    fn the_lockout_settings_are_named_and_held_at_run_time() {
        for setting in ProfileSetting::ALL {
            assert_eq!(
                setting.held_at_run_time(),
                LOCKOUT_SETTINGS.contains(&setting),
                "{setting}"
            );
        }
        let names: Vec<&str> = LOCKOUT_SETTINGS.iter().map(|s| s.name()).collect();
        assert_eq!(
            names,
            [
                "lockout_max_attempts",
                "lockout_throttle_first_delay",
                "lockout_throttle_max_delay"
            ]
        );
    }

    #[cfg(feature = "device")]
    #[test]
    fn strict_step_up_asks_for_step_up_where_the_profile_does() {
        use axess_core::authn::factor::FactorKind;
        use axess_core::authn::service::StepUpPolicy;
        let p = SecurityProfile::Strict.values();
        assert_eq!(p.step_up, StepUpPolicy::default());

        let base = StepUpPolicy::builder()
            .trusted(vec![])
            .seen(vec![FactorKind::Fido2])
            .revoked(vec![])
            .build();
        let applied = p.step_up_policy(base);
        assert_eq!(applied.trusted, [FactorKind::Totp], "an empty level asks");
        assert_eq!(
            applied.seen,
            [FactorKind::Fido2],
            "a list of its own is kept"
        );
        assert_eq!(applied.unknown, [FactorKind::Totp]);
        assert!(
            applied.revoked.is_empty(),
            "an empty revoked list stands for the unknown one, which asks"
        );

        let none = StepUpPolicy::builder()
            .unknown(vec![])
            .seen(vec![])
            .trusted(vec![])
            .revoked(vec![])
            .build();
        let applied = p.step_up_policy(none);
        for list in [&applied.unknown, &applied.seen, &applied.trusted] {
            assert_eq!(list, &[FactorKind::Totp]);
        }
        assert!(
            !applied
                .for_level(axess_core::device::types::DeviceTrustLevel::Revoked)
                .is_empty()
        );
        assert_eq!(
            p.step_up_policy(applied.clone()),
            applied,
            "a second application changes nothing"
        );
    }

    #[cfg(feature = "testing")]
    mod waived {
        use super::super::held_at_run_time::{
            advance, plain, request, strict, throttled_for, wrong,
        };
        use axess_core::authn::service::FactorOutcome;
        use axess_core::authn::types::{LockoutPolicy, Throttle};
        use axess_core::profile::ProfileSetting;
        use axess_core::testing::fixtures as common;
        use std::time::Duration;

        /// A waived lockout floor is left as the store gives it, and the
        /// service lists the setting among its deviations.
        #[tokio::test]
        async fn a_waived_lockout_floor_is_left_to_the_store_and_reported() {
            let clock = common::test_clock();
            let service = strict(plain(LockoutPolicy::default().without_throttle(), &clock))
                .waive_profile_floor(ProfileSetting::LockoutThrottleFirstDelay)
                .build();
            assert_eq!(
                service.profile_deviations(),
                [ProfileSetting::LockoutThrottleFirstDelay]
            );
            let request = request(&service);
            for _ in 0..3 {
                assert!(matches!(
                    wrong(&request).await,
                    FactorOutcome::InvalidCredential
                ));
            }
        }

        /// With the attempts waived, a store's ten attempts stand, and the
        /// sixth wrong guess is still only wrong.
        #[tokio::test]
        async fn waived_attempts_leave_the_stores_count() {
            let clock = common::test_clock();
            let lenient = LockoutPolicy {
                max_attempts: 10,
                ..LockoutPolicy::default()
            };
            let service = strict(plain(lenient, &clock))
                .waive_profile_floor(ProfileSetting::LockoutMaxAttempts)
                .build();
            assert_eq!(
                service.profile_deviations(),
                [ProfileSetting::LockoutMaxAttempts]
            );
            let request = request(&service);
            for wait in [2, 4, 8, 16, 32] {
                assert!(matches!(
                    wrong(&request).await,
                    FactorOutcome::InvalidCredential
                ));
                advance(&clock, Duration::from_secs(wait));
            }
            assert!(matches!(
                wrong(&request).await,
                FactorOutcome::InvalidCredential
            ));
        }

        /// With only the largest delay waived, the first delay is still held:
        /// the doubling stops at the largest delay, so a store's shorter one,
        /// or none at all, must not cap the profile's first delay below it.
        #[tokio::test]
        async fn a_waived_largest_delay_does_not_cap_the_held_first_delay() {
            let quick = LockoutPolicy {
                throttle: Some(Throttle {
                    first_delay: Duration::from_secs(1),
                    max_delay: Duration::from_secs(1),
                    ..Throttle::default()
                }),
                ..LockoutPolicy::default()
            };
            for store in [LockoutPolicy::default().without_throttle(), quick] {
                let clock = common::test_clock();
                let service = strict(plain(store.clone(), &clock))
                    .waive_profile_floor(ProfileSetting::LockoutThrottleMaxDelay)
                    .build();
                let request = request(&service);
                wrong(&request).await;
                let second = wrong(&request).await;
                assert_eq!(
                    throttled_for(&second),
                    Some(Duration::from_secs(2)),
                    "a store's throttle {:?} with the largest delay waived: {second:?}",
                    store.throttle
                );
            }
        }
    }
}

// ── The refresh and lockout appliers never loosen ────────────────────────────

mod properties {
    use axess_core::authn::types::{LockoutPolicy, Throttle};
    use axess_core::profile::SecurityProfile;
    use axess_core::session::refresh::RefreshTokenConfig;
    use proptest::prelude::*;
    use std::time::Duration;

    fn profile() -> impl Strategy<Value = SecurityProfile> {
        prop_oneof![
            Just(SecurityProfile::Standard),
            Just(SecurityProfile::Strict)
        ]
    }

    fn delay() -> impl Strategy<Value = Duration> {
        (0u64..1_000).prop_map(Duration::from_secs)
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            ..ProptestConfig::default()
        })]

        /// The reuse grace and the per-user cap come out as the tighter of
        /// the two, rotation is never turned off, and a second application
        /// changes nothing.
        #[test]
        fn the_refresh_reuse_grace_cap_and_rotation_are_the_tighter_and_stable(
            profile in profile(),
            grace in delay(),
            cap in 0usize..100,
            rotation in any::<bool>(),
        ) {
            let p = profile.values();
            let base = RefreshTokenConfig {
                reuse_grace: grace,
                max_per_user: cap,
                rotation,
                ..RefreshTokenConfig::default()
            };
            let once = p.refresh_config(base);
            prop_assert_eq!(once.reuse_grace, grace.min(p.refresh_reuse_grace));
            prop_assert_eq!(once.max_per_user, cap.min(p.refresh_max_per_user));
            prop_assert_eq!(once.rotation, rotation || p.refresh_rotation_required);
            let twice = p.refresh_config(once.clone());
            prop_assert_eq!(twice.reuse_grace, once.reuse_grace);
            prop_assert_eq!(twice.max_per_user, once.max_per_user);
            prop_assert_eq!(twice.rotation, once.rotation);
        }

        /// The attempts in force come out as the fewer of the two, every
        /// throttle delay is at least the profile's and the policy's own, so
        /// none is looser than either had it, and a second application
        /// changes nothing.
        #[test]
        fn the_lockout_policy_is_never_loosened_and_is_stable(
            profile in profile(),
            attempts in 0u32..20,
            delays in proptest::option::of((delay(), delay())),
        ) {
            let p = profile.values();
            let base = LockoutPolicy {
                max_attempts: attempts,
                throttle: delays.map(|(first_delay, max_delay)| Throttle {
                    first_delay,
                    max_delay,
                    ..Throttle::default()
                }),
                ..LockoutPolicy::default()
            };
            let floor = LockoutPolicy {
                max_attempts: p.lockout_max_attempts,
                throttle: Some(Throttle {
                    first_delay: p.lockout_throttle_first_delay,
                    max_delay: p.lockout_throttle_max_delay,
                    ..Throttle::default()
                }),
                ..LockoutPolicy::default()
            };
            let once = p.lockout_policy(base.clone());
            prop_assert_eq!(
                once.effective_max_attempts(),
                base.effective_max_attempts().min(floor.effective_max_attempts())
            );
            let held = once.throttle.expect("a profile with a throttle gives one");
            for failures in 1..=12 {
                for side in [&base, &floor] {
                    let own = side.throttle.map_or(Duration::ZERO, |t| t.delay_after(failures));
                    prop_assert!(
                        held.delay_after(failures) >= own,
                        "after {} failures: {:?} against {:?}",
                        failures,
                        held,
                        side.throttle
                    );
                }
            }
            let twice = p.lockout_policy(once.clone());
            prop_assert_eq!(twice.max_attempts, once.max_attempts);
            prop_assert_eq!(twice.throttle, once.throttle);
        }
    }
}
