//! Tests for the parent `extractor` module.
//!
//! Lives in a sibling sub-module. Tests reach the
//! `pub(crate)` `SessionInner` / `SessionHandle` shape, so they stay
//! inside the crate. Two original cfg-test mods (`custom_bag_tests`
//! and `extractor_tests`) are preserved verbatim under this file.

#[cfg(test)]
mod custom_bag_tests {
    use super::super::*;
    use crate::session::layer::SessionInner;

    fn make_session() -> AuthSession {
        let inner = SessionInner::detached(std::sync::Arc::new(axess_rng::SystemRng));
        AuthSession::from_handle(crate::session::layer::SessionHandle::new(inner))
    }

    /// A session put into a pending workflow carries the fingerprint of the
    /// client that did it, so the cookie cannot be replayed from another.
    #[tokio::test]
    async fn a_pending_workflow_binds_the_request_fingerprint() {
        let session = make_session();
        session.handle().0.write().await.pending_fingerprint = Some("fp-client".into());
        session
            .set_pending_workflow(
                axess_identity::testing::user("u-wf"),
                axess_identity::testing::tenant("t-wf"),
                crate::session::data::WorkflowState::new(
                    crate::session::data::WorkflowKind::Signup,
                    2,
                    axess_clock::testing::MockClock::reference_time(),
                ),
            )
            .await;
        assert_eq!(
            session.data().await.fingerprint.as_deref(),
            Some("fp-client")
        );
    }

    /// Entering a partial-login state replaces the session id, so an id
    /// planted before the login does not carry the login's state.
    #[tokio::test]
    async fn partial_login_states_rotate_the_session_id() {
        let user = axess_identity::testing::user("u-rot");
        let tenant = axess_identity::testing::tenant("t-rot");

        let session = make_session();
        let before = session.peek_session_key().await;
        session.set_identifying(user, tenant).await;
        {
            let g = session.handle().0.read().await;
            assert!(g.regenerate, "identifying must rotate the id");
            assert_eq!(g.pre_cycle, Some(before));
        }

        let session = make_session();
        let before = session.peek_session_key().await;
        session
            .begin_authenticating(user, tenant, "password".into(), vec![])
            .await;
        let g = session.handle().0.read().await;
        assert!(g.regenerate, "authenticating must rotate the id");
        assert_eq!(g.pre_cycle, Some(before));
    }

    /// The factor a person picked belongs to the login it was picked in: a
    /// new login of the same user, by the same method, begins with no pick,
    /// so one left by an abandoned login is not taken for the new login's
    /// step.
    #[tokio::test]
    async fn a_new_login_drops_the_factor_pick_of_an_abandoned_one() {
        use crate::authn::factor::{FactorKind, FactorStep};
        let user = axess_identity::testing::user("alice");
        let tenant = axess_identity::testing::tenant("acme");
        let steps = vec![FactorStep::AnyOf(vec![
            FactorKind::Password,
            FactorKind::Fido2,
        ])];
        let session = make_session();
        session
            .begin_authenticating(user, tenant, "password".into(), steps.clone())
            .await;
        let pick = serde_json::json!({
            "kind": FactorKind::Fido2,
            "user": user.to_string(),
            "steps_left": 1,
        });
        assert!(session.set_custom("axess.factor.chosen", pick).await);

        session
            .begin_authenticating(user, tenant, "password".into(), steps)
            .await;

        let left = session.get_custom("axess.factor.chosen").await;
        assert!(left.is_none(), "the new login has no pick: {left:?}");
    }

    /// Becoming authenticated drops what the visitor put in the session
    /// before the login, except the key the login owns for the flow in
    /// flight.
    #[tokio::test]
    async fn becoming_authenticated_clears_pre_login_custom_data() {
        let session = make_session();
        session
            .set_custom("planted", serde_json::json!("by the visitor"))
            .await;
        session
            .set_custom(
                crate::session::data::LOGIN_FLOW_KEY,
                serde_json::json!({"started": true}),
            )
            .await;

        session
            .set_authenticated(
                axess_identity::testing::user("alice"),
                axess_identity::testing::tenant("acme"),
                axess_clock::testing::MockClock::reference_time(),
            )
            .await;

        assert!(session.get_custom("planted").await.is_none());
        assert!(
            session
                .get_custom(crate::session::data::LOGIN_FLOW_KEY)
                .await
                .is_some(),
            "the key the login owns survives its own transition"
        );
    }

    /// The keys an application registered ride across; nothing else does.
    #[tokio::test]
    async fn registered_custom_keys_survive_the_login() {
        let session = make_session();
        session.set_custom("locale", serde_json::json!("sv")).await;
        session.set_custom("cart", serde_json::json!([1])).await;

        session
            .set_authenticated_keeping(
                axess_identity::testing::user("alice"),
                axess_identity::testing::tenant("acme"),
                axess_clock::testing::MockClock::reference_time(),
                None,
                &["locale".to_owned()],
            )
            .await;

        assert_eq!(
            session.get_custom("locale").await,
            Some(serde_json::json!("sv"))
        );
        assert!(session.get_custom("cart").await.is_none());
    }

    /// A multi-factor login completes through the same clearing.
    #[tokio::test]
    async fn completing_a_factor_chain_clears_pre_login_custom_data() {
        use crate::authn::factor::{FactorKind, FactorStep};
        let session = make_session();
        session.set_custom("planted", serde_json::json!(1)).await;
        session
            .begin_authenticating(
                axess_identity::testing::user("alice"),
                axess_identity::testing::tenant("acme"),
                "password".into(),
                vec![FactorStep::Required(FactorKind::Password)],
            )
            .await;
        session
            .advance_factor(
                crate::authn::assurance::FactorAssurance::for_kind(
                    FactorKind::Password,
                    axess_clock::testing::MockClock::reference_time(),
                ),
                &[],
            )
            .await;

        assert!(session.is_authenticated().await);
        assert!(session.get_custom("planted").await.is_none());
    }

    /// `clear` retires the identifier that carried the authenticated session.
    #[tokio::test]
    async fn clear_rotates_the_session_id() {
        let session = make_session();
        session
            .set_authenticated(
                axess_identity::testing::user("alice"),
                axess_identity::testing::tenant("acme"),
                axess_clock::testing::MockClock::reference_time(),
            )
            .await;
        let before = session.session_key().await;
        session.clear().await;
        assert!(session.auth_state().await.is_guest());
        assert_ne!(session.session_key().await, before);
    }

    /// A bag stored as a non-object (an array here) is replaced by an object
    /// instead of panicking on the string index.
    #[tokio::test]
    async fn set_custom_on_a_non_object_bag_does_not_panic() {
        let session = make_session();
        session.handle().0.write().await.data.custom = serde_json::json!([1, 2, 3]);

        assert!(session.set_custom("k", serde_json::json!("v")).await);

        let bag = session.with_data(|d| d.custom.clone()).await;
        assert_eq!(bag, serde_json::json!({ "k": "v" }));
    }

    /// The byte count equals the length of the compact serialization.
    #[test]
    fn json_byte_len_matches_the_serialized_length() {
        for v in [
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!({ "a": [1, 2.5, "x\"y"], "b": { "c": null }, "é": "ü" }),
        ] {
            assert_eq!(
                crate::session::data::json_byte_len(&v),
                serde_json::to_vec(&v).unwrap().len(),
                "{v}"
            );
        }
    }

    /// Closure-form accessor borrows the state without
    /// cloning. We can't observe the absence of a clone directly, but
    /// we can prove the closure runs and returns the projected value.
    #[tokio::test]
    async fn with_auth_state_borrows_and_projects() {
        let session = make_session();
        // Default state is Guest.
        let is_guest = session.with_auth_state(|s| s.is_guest()).await;
        assert!(is_guest);
    }

    /// with_data sees mutations applied via the public mutators.
    #[tokio::test]
    async fn with_data_sees_set_custom() {
        let session = make_session();
        session.set_custom("key", serde_json::json!("value")).await;
        let observed = session
            .with_data(|d| {
                d.custom
                    .get("key")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .await;
        assert_eq!(observed.as_deref(), Some("value"));
    }

    /// Mutate_custom runs the closure under one write lock and
    /// removes multiple keys atomically (observable: every targeted
    /// key is gone after the call).
    #[tokio::test]
    async fn mutate_custom_removes_keys_atomically() {
        let session = make_session();
        session.set_custom("a", serde_json::json!(1)).await;
        session.set_custom("b", serde_json::json!(2)).await;
        session.set_custom("c", serde_json::json!(3)).await;
        session
            .mutate_custom(|obj| {
                obj.remove("a");
                obj.remove("b");
            })
            .await;
        let after = session.with_data(|d| d.custom.clone()).await;
        let map = after.as_object().expect("custom is an object");
        assert!(!map.contains_key("a"));
        assert!(!map.contains_key("b"));
        assert!(map.contains_key("c"));
    }

    /// Mutate_custom marks the session modified when the
    /// closure changes the bag (so the layer flushes on response).
    #[tokio::test]
    async fn mutate_custom_marks_modified_when_changed() {
        let session = make_session();
        session.set_custom("k", serde_json::json!("v")).await;
        // Reset modified to observe just the next operation.
        {
            let mut g = session.handle().0.write().await;
            g.modified = false;
        }
        session
            .mutate_custom(|obj| {
                obj.remove("k");
            })
            .await;
        let modified = { session.handle().0.read().await.modified };
        assert!(modified, "removing a key should mark session modified");
    }

    /// A no-op closure does NOT mark modified (the JSON byte
    /// length is unchanged, so we skip the dirty flag).
    #[tokio::test]
    async fn mutate_custom_no_op_does_not_mark_modified() {
        let session = make_session();
        session.set_custom("k", serde_json::json!("v")).await;
        {
            let mut g = session.handle().0.write().await;
            g.modified = false;
        }
        session.mutate_custom(|_| { /* noop */ }).await;
        let modified = { session.handle().0.read().await.modified };
        assert!(!modified, "no-op mutate_custom should not mark modified");
    }

    /// A change that keeps the bag's serialized length (a nonce rotated to one of
    /// the same length, an OAuth state swapped for another) is still a change
    /// and must mark the session modified, or the old value stays live.
    #[tokio::test]
    async fn mutate_custom_marks_a_change_of_equal_length() {
        let session = make_session();
        session
            .mutate_custom(|bag| {
                bag.insert("state".into(), serde_json::json!("aaaa"));
            })
            .await;
        session.handle().0.write().await.modified = false;
        session
            .mutate_custom(|bag| {
                bag.insert("state".into(), serde_json::json!("bbbb"));
            })
            .await;
        assert!(
            session.handle().0.read().await.modified,
            "an equal-length change must be persisted"
        );
        session.handle().0.write().await.modified = false;
        session.mutate_custom(|_| {}).await;
        assert!(
            !session.handle().0.read().await.modified,
            "no change, no write"
        );
    }
}

#[cfg(test)]
mod extractor_tests {
    use super::super::*;
    use crate::session::layer::SessionInner;

    fn make_session() -> AuthSession {
        let inner = SessionInner::detached(std::sync::Arc::new(axess_rng::SystemRng));
        AuthSession::from_handle(crate::session::layer::SessionHandle::new(inner))
    }

    /// `snapshot()` returns `Some(AuthSnapshot)` for an
    /// `Authenticated` state with the live `(user, tenant, session_key,
    /// authn_time)` quadruple. Pins the function body and the
    /// `Authenticated` match arm against `-> None` and
    /// `delete match arm` mutations.
    #[tokio::test]
    async fn snapshot_returns_some_for_authenticated_state() {
        let session = make_session();
        let user = axess_identity::testing::user("u-1");
        let tenant = axess_identity::testing::tenant("t-1");
        let now = axess_clock::testing::MockClock::reference_time();
        session.set_authenticated(user, tenant, now).await;

        let snap = session
            .snapshot()
            .await
            .expect("authenticated must yield Some");
        assert_eq!(snap.user_id, user);
        assert_eq!(snap.tenant_id, tenant);
        assert_eq!(snap.authn_time, now);
        assert_eq!(
            snap.signed_in_at, now,
            "a direct transition is its own login"
        );
        assert_eq!(snap.session_key, session.session_key().await);
        assert_eq!(snap.impersonation, None);
    }

    /// The snapshot carries the impersonation, read under the same lock as
    /// the user it is an impersonation of.
    #[tokio::test]
    async fn snapshot_carries_the_impersonation() {
        let session = make_session();
        let now = axess_clock::testing::MockClock::reference_time();
        session
            .set_authenticated(
                axess_identity::testing::user("u-1"),
                axess_identity::testing::tenant("t-1"),
                now,
            )
            .await;
        let admin = axess_identity::testing::user("admin");
        assert!(session.set_impersonator(admin, now).await);

        let snap = session.snapshot().await.expect("authenticated");
        assert_eq!(
            snap.impersonation,
            Some(crate::session::Impersonation { admin, since: now })
        );
    }

    /// `snapshot()` returns `None` for non-Authenticated
    /// states. Pairs with the Some-test to discriminate the
    /// `-> None` mutation from the `delete match arm` mutation.
    #[tokio::test]
    async fn snapshot_returns_none_for_guest_state() {
        let session = make_session();
        assert!(session.snapshot().await.is_none());
    }

    /// `record_attempt_at` increments `attempt_count` by 1
    /// and stamps `last_attempt`. Three successive calls land at 1,
    /// 2, 3: discriminates `+= → *=` (which would fix the count at
    /// 0 since `0 * 1 == 0`) from the original.
    #[tokio::test]
    async fn record_attempt_at_increments_and_stamps_time() {
        let session = make_session();
        let user = axess_identity::testing::user("u");
        let tenant = axess_identity::testing::tenant("t");
        session
            .begin_authenticating(user, tenant, std::sync::Arc::from("password"), vec![])
            .await;

        let t1 = axess_clock::testing::MockClock::reference_time();
        for expected_count in 1u32..=3 {
            session.record_attempt_at(t1).await;
            let count = session
                .with_auth_state(|s| match s {
                    AuthState::Authenticating {
                        attempt_count,
                        last_attempt,
                        ..
                    } => Some((*attempt_count, *last_attempt)),
                    _ => None,
                })
                .await
                .expect("Authenticating state");
            assert_eq!(count.0, expected_count, "attempt_count must increment by 1");
            assert_eq!(count.1, Some(t1), "last_attempt must be stamped");
        }
    }

    /// `set_identifying` transitions Guest → Identifying
    /// with the provided ids. Mutation `-> ()` would leave the
    /// state at Guest and the test would observe no transition.
    #[tokio::test]
    async fn set_identifying_transitions_state() {
        let session = make_session();
        assert!(session.with_auth_state(|s| s.is_guest()).await);

        let user = axess_identity::testing::user("alice");
        let tenant = axess_identity::testing::tenant("acme");
        session.set_identifying(user, tenant).await;

        let saw = session
            .with_auth_state(|s| match s {
                AuthState::Identifying { user_id, tenant_id } => Some((*user_id, *tenant_id)),
                _ => None,
            })
            .await
            .expect("expected Identifying state");
        assert_eq!(saw.0, user);
        assert_eq!(saw.1, tenant);
    }

    /// `clear_custom` empties the custom JSON bag. Mutation
    /// `-> ()` would leave the bag populated.
    #[tokio::test]
    async fn clear_custom_wipes_the_bag() {
        let session = make_session();
        session.set_custom("k1", serde_json::json!("v1")).await;
        session.set_custom("k2", serde_json::json!(2)).await;
        assert!(session.get_custom("k1").await.is_some());

        session.clear_custom().await;

        assert!(session.get_custom("k1").await.is_none());
        assert!(session.get_custom("k2").await.is_none());
        let bag = session.with_data(|d| d.custom.clone()).await;
        let map = bag.as_object().expect("custom is object");
        assert!(map.is_empty(), "clear_custom must yield an empty object");
    }

    /// `remove_custom` returns `true` only if a key was
    /// actually removed. Pins both `-> true` and `-> false` body
    /// mutations: present-key returns true, absent-key returns false.
    #[tokio::test]
    async fn remove_custom_returns_true_only_when_key_present() {
        let session = make_session();
        session.set_custom("present", serde_json::json!(1)).await;

        // Absent key first; original returns false; `-> true` mutation flips.
        let absent = session.remove_custom("never-set").await;
        assert!(!absent, "remove_custom on absent key must return false");

        // Present key; original returns true; `-> false` mutation flips.
        let present = session.remove_custom("present").await;
        assert!(present, "remove_custom on present key must return true");

        // Idempotent: second remove is now absent.
        let again = session.remove_custom("present").await;
        assert!(!again);
    }

    /// `set_custom` rejects a write that would push the bag
    /// **strictly above** `max_custom_bytes`. At exactly the limit the
    /// write succeeds; one byte over fails. Pins the `>` operator
    /// against `>=` (which would reject at exactly the limit).
    #[tokio::test]
    async fn set_custom_size_boundary_is_strict_greater_than() {
        let session = make_session();
        // Shrink the cap so the test runs fast.
        const CAP: usize = 256;
        {
            let mut g = session.handle().0.write().await;
            g.max_custom_bytes = CAP;
        }
        // Empty object is ~2 bytes ("{}"). With key "k" and a string
        // value "v...v" of length N, total ≈ 8 + N. Aim for exactly CAP.
        // Compute the value length so the full JSON ends up at
        // exactly CAP bytes. Empirically `{"k":"<value>"}` = 8 + len.
        let target_value_len = CAP - 8;
        let exactly_at_cap = "v".repeat(target_value_len);
        let just_over_cap = "v".repeat(target_value_len + 1);

        let ok = session
            .set_custom("k", serde_json::json!(exactly_at_cap))
            .await;
        assert!(
            ok,
            "at exactly max_custom_bytes the write must succeed (> not >=)"
        );

        // Now overwriting with one byte more must fail.
        let rejected = session
            .set_custom("k", serde_json::json!(just_over_cap))
            .await;
        assert!(!rejected, "one byte over max_custom_bytes must reject");
        // And the original value remains.
        let stored = session
            .get_custom("k")
            .await
            .and_then(|v| v.as_str().map(|s| s.to_string()));
        assert_eq!(stored, Some(exactly_at_cap));
    }

    /// max_custom_bytes == 0 means "no limit". Mutation `> → >=` would
    /// turn that into "always reject", silently dropping every custom
    /// value. Pin the unlimited semantics by writing a value larger
    /// than any plausible default cap.
    #[tokio::test]
    async fn set_custom_with_zero_limit_accepts_any_size() {
        let session = make_session();
        {
            let mut g = session.handle().0.write().await;
            g.max_custom_bytes = 0;
        }
        let large_value = "v".repeat(10_000);
        let stored = session
            .set_custom("k", serde_json::json!(large_value))
            .await;
        assert!(
            stored,
            "limit == 0 means unlimited; mutation `>= 0` would always reject"
        );
    }

    /// `is_authenticated()` reflects the AuthState flag. Kills the
    /// `-> bool with true` mutation by asserting the default (Guest)
    /// session is NOT authenticated.
    #[tokio::test]
    async fn is_authenticated_false_for_default_guest_session() {
        let session = make_session();
        assert!(!session.is_authenticated().await);
    }

    /// `is_authenticated()` returns true after promoting to Authenticated.
    #[tokio::test]
    async fn is_authenticated_true_after_set_authenticated() {
        let session = make_session();
        let user = axess_identity::testing::user("u-isauth");
        let tenant = axess_identity::testing::tenant("t-isauth");
        session
            .set_authenticated(
                user,
                tenant,
                axess_clock::testing::MockClock::reference_time(),
            )
            .await;
        assert!(session.is_authenticated().await);
    }

    /// `auth_state()` returns the live state. Kills the
    /// `-> Default::default()` mutation by asserting a non-default
    /// state after promoting.
    #[tokio::test]
    async fn auth_state_reflects_set_authenticated() {
        let session = make_session();
        let user = axess_identity::testing::user("u-state");
        let tenant = axess_identity::testing::tenant("t-state");
        session
            .set_authenticated(
                user,
                tenant,
                axess_clock::testing::MockClock::reference_time(),
            )
            .await;
        let state = session.auth_state().await;
        assert!(matches!(state, AuthState::Authenticated { .. }));
    }

    /// `data()` returns the live `SessionData`. Kills the
    /// `-> Default::default()` mutation: after `set_custom`,
    /// `data()` must observe the value (default would not).
    #[tokio::test]
    async fn data_reflects_set_custom() {
        let session = make_session();
        session.set_custom("k", serde_json::json!("v")).await;
        let data = session.data().await;
        assert_eq!(data.custom.get("k").and_then(|v| v.as_str()), Some("v"));
    }

    /// `authenticated_ids()` returns `(user, tenant)` for the
    /// Authenticated arm. Kills the `-> None` mutation and the
    /// `delete match arm` mutation simultaneously.
    #[tokio::test]
    async fn authenticated_ids_returns_some_for_authenticated() {
        let session = make_session();
        let user = axess_identity::testing::user("u-ids");
        let tenant = axess_identity::testing::tenant("t-ids");
        session
            .set_authenticated(
                user,
                tenant,
                axess_clock::testing::MockClock::reference_time(),
            )
            .await;
        let ids = session.authenticated_ids().await;
        assert_eq!(ids, Some((user, tenant)));
    }

    #[tokio::test]
    async fn authenticated_ids_returns_none_for_guest() {
        let session = make_session();
        assert_eq!(session.authenticated_ids().await, None);
    }

    /// `set_pending_workflow` transitions to `PendingWorkflow`. The
    /// `-> ()` mutation drops the side effect; pin via a downstream
    /// state observation.
    #[tokio::test]
    async fn set_pending_workflow_transitions_state() {
        use crate::session::data::{WorkflowKind, WorkflowState};
        let session = make_session();
        let user = axess_identity::testing::user("u-pend");
        let tenant = axess_identity::testing::tenant("t-pend");
        let workflow = WorkflowState::new(
            WorkflowKind::Signup,
            3,
            axess_clock::testing::MockClock::reference_time(),
        );
        session.set_pending_workflow(user, tenant, workflow).await;
        let state = session.auth_state().await;
        assert!(matches!(state, AuthState::PendingWorkflow { .. }));
    }

    /// A pending workflow begins under a fresh id, as an identifying or
    /// authenticating session does: the id the visitor arrived with may have
    /// been planted.
    #[tokio::test]
    async fn set_pending_workflow_rotates_the_session_id() {
        use crate::session::data::{WorkflowKind, WorkflowState};
        let session = make_session();
        let before = session.session_key().await;
        let user = axess_identity::testing::user("u-pend");
        let tenant = axess_identity::testing::tenant("t-pend");
        let workflow = WorkflowState::new(
            WorkflowKind::Signup,
            3,
            axess_clock::testing::MockClock::reference_time(),
        );

        session.set_pending_workflow(user, tenant, workflow).await;

        assert_ne!(session.session_key().await, before);
    }

    /// `clear()` resets the session to Guest with empty data. The
    /// `-> ()` mutation skips the wipe.
    #[tokio::test]
    async fn clear_resets_to_guest_and_drops_custom() {
        let session = make_session();
        let user = axess_identity::testing::user("u-clr");
        let tenant = axess_identity::testing::tenant("t-clr");
        session
            .set_authenticated(
                user,
                tenant,
                axess_clock::testing::MockClock::reference_time(),
            )
            .await;
        session.set_custom("k", serde_json::json!("v")).await;
        session.clear().await;
        assert!(matches!(session.auth_state().await, AuthState::Guest));
        assert!(session.get_custom("k").await.is_none());
    }

    /// `regenerate()` flags the session for ID-cycle on save. The
    /// `-> ()` mutation skips the flag set.
    #[tokio::test]
    async fn regenerate_sets_the_regenerate_flag() {
        let session = make_session();
        session.regenerate().await;
        let g = session.handle().0.read().await;
        assert!(g.regenerate);
    }

    /// `take_custom` removes the key and returns it; absent key
    /// returns `None`. Kills the `-> None` and
    /// `-> Some(Default::default())` mutations.
    #[tokio::test]
    async fn take_custom_returns_and_removes_present_value() {
        let session = make_session();
        session.set_custom("k", serde_json::json!("v")).await;
        let taken = session.take_custom("k").await;
        assert_eq!(taken, Some(serde_json::json!("v")));
        assert!(session.get_custom("k").await.is_none());
    }

    #[tokio::test]
    async fn take_custom_returns_none_for_absent_key() {
        let session = make_session();
        assert!(session.take_custom("missing").await.is_none());
    }

    /// `device_id()` returns the value stored on `SessionData`,
    /// not the unconditional `None` the `-> None` body-replacement
    /// mutation produces.
    #[tokio::test]
    async fn device_id_returns_session_data_value() {
        let session = make_session();
        // Default Guest session: no device.
        assert!(session.device_id().await.is_none());

        // Populate device_id directly on the inner data and re-read.
        let device = axess_identity::testing::device("dev-extractor");
        {
            session.handle().0.write().await.data.device_id = Some(device);
        }
        assert_eq!(
            session.device_id().await,
            Some(device),
            "device_id must reflect SessionData; `-> None` mutation would always return None"
        );
    }

    /// The key is the session's name everywhere but the cookie: it is the
    /// key the cookie's session holds. Reading it marks the session as
    /// needed beyond the request; the observers' read does not.
    #[tokio::test]
    async fn the_key_names_the_cookies_session_and_only_the_handlers_read_marks_it() {
        let session = make_session();
        let key = session.peek_session_key().await;
        assert!(
            !session.handle().0.read().await.needs_persist,
            "an observer's read does not store a session"
        );
        assert_eq!(
            key,
            *session.handle().0.read().await.session.key(),
            "the key is the cookie's session's key"
        );
        assert_eq!(session.session_key().await, key);
        assert!(
            session.handle().0.read().await.needs_persist,
            "a handler that reads the key keys something on it"
        );
    }

    /// `SessionMissing::into_response` MUST emit a non-default
    /// HTTP response: specifically a 500-equivalent. The mutation
    /// `-> Default::default()` would produce an empty 200 OK, hiding
    /// the misconfiguration (missing `Sessions`) from operators.
    #[test]
    fn session_missing_into_response_is_internal_server_error() {
        use axum::response::IntoResponse;
        let response = SessionMissing.into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "SessionMissing must surface as 500, not Default::default()"
        );
    }
}

/// The session extractors under a state of the stack, for a request that
/// carries no session: the defensive answer, a 500, never a guest.
#[cfg(test)]
mod no_carrier_tests {
    use super::super::*;
    use crate::stack::{BeforeCsrf, Guarded, SessionOnly, Stacked};

    #[tokio::test]
    async fn a_request_with_no_session_is_refused_by_each_session_extractor() {
        let (mut parts, ()) = axum::http::Request::new(()).into_parts();
        let guarded = Stacked::<Guarded>::new(());
        assert!(matches!(
            AuthSession::from_request_parts(&mut parts, &guarded).await,
            Err(SessionMissing)
        ));
        let session_only = Stacked::<SessionOnly>::new(());
        assert!(
            AuthSession::from_request_parts(&mut parts, &session_only)
                .await
                .is_err()
        );
        let before_csrf = Stacked::<BeforeCsrf>::new(());
        assert!(matches!(
            ReadOnlySession::from_request_parts(&mut parts, &before_csrf).await,
            Err(SessionMissing)
        ));
    }
}
