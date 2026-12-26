//! Per-request session handle injected into request extensions.
//!
//! `SessionHandle` wraps the mutable `SessionInner` in an `Arc` holding its
//! `RwLock`, so the inner service and the outer middleware share a single
//! source of truth, and beside the lock the answer the workload steps gave
//! the request. The handle is the only thing extractors take by reference;
//! `SessionInner` itself stays `pub(crate)` so external code can only
//! reach it through the typed `AuthSession` extractor surface.

use super::age::AgeCaps;
use super::audit::{LayerSessionEnded, SessionEndReason};
use super::entries::EntryLedger;
use super::held::HeldData;
use super::lifecycle::ended_record;
use super::lost_write::note_lost_write;
use super::signing::CookieSession;
use super::swap::{Swap, SwapStore, Swapped, swap_merging};
use crate::authn::ids::{DeviceId, UserId};
use crate::principal::{PrincipalSteps, WorkloadAnswer};
use crate::session::UncheckedSession;
use crate::session::data::{CustomLimits, LoginClaim, merge_rotating_within};
use crate::session::id::SessionKey;
use crate::session::store::SessionRegistryHandle;
use axess_rng::SecureRng;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::RwLock;

/// The per-request session handle injected into request extensions.
///
/// This is an internal type; handlers access the session through [`AuthSession`].
///
/// [`AuthSession`]: crate::session::extractor::AuthSession
#[derive(Clone)]
pub(crate) struct SessionHandle(pub(crate) Arc<HandleState>);

/// The per-request allocation a [`SessionHandle`] shares: the session behind
/// its lock, and beside it the answer the workload steps gave for this
/// request, kept so each credential is presented once however many readers
/// ask, and whether the request's write of the session is required and
/// was made. The steps' `.await` never holds the session lock. It
/// dereferences to the lock, so `handle.0.read()` reads the session.
pub(crate) struct HandleState {
    session: RwLock<SessionInner>,
    workloads: tokio::sync::OnceCell<WorkloadAnswer>,
    /// The handler required the session to be stored as the request leaves
    /// it ([`AuthSession::must_persist`]).
    ///
    /// [`AuthSession::must_persist`]: crate::session::extractor::AuthSession::must_persist
    must_persist: AtomicBool,
    /// The finish stored the session as the request left it, or found
    /// nothing of the request's to store. Set by the finish alone, so a
    /// finish that never ran leaves it unset.
    persisted: AtomicBool,
    /// The finish stored nothing of the session, because the request's could
    /// not be checked ([`SessionInner::unverified`]). Set by the finish alone.
    left_unverified: AtomicBool,
    /// The handler gave up a session that could not be checked (a sign-out):
    /// the response takes its cookie from the client.
    drops_client_cookie: AtomicBool,
}

impl std::ops::Deref for HandleState {
    type Target = RwLock<SessionInner>;

    fn deref(&self) -> &RwLock<SessionInner> {
        &self.session
    }
}

/// What every handle of one session layer shares, held by `Arc` so a
/// request clones one pointer: the RNG ids are minted from, the principal
/// steps, the runtime the sessions were built in, the layer's age caps and its
/// metric sinks.
pub(crate) struct HandleShared {
    pub(crate) rng: Arc<dyn SecureRng>,
    pub(crate) principals: PrincipalSteps,
    /// The runtime the sessions were built in, if any: where a request
    /// future dropped outside every runtime still finishes its session.
    /// Read only on that drop, so a request pays nothing for it.
    pub(crate) runtime: Option<tokio::runtime::Handle>,
    /// `None` for a handle no layer stands behind.
    pub(crate) ages: Option<AgeCaps>,
    /// Where a write of the session made while the handler runs reports.
    pub(crate) metrics: Option<crate::metrics::MetricSinks>,
}

impl HandleShared {
    /// The RNG, the principal steps, the runtime, the age caps and the
    /// metric sinks a layer's handles share.
    pub(crate) fn new(
        rng: Arc<dyn SecureRng>,
        principals: PrincipalSteps,
        runtime: Option<tokio::runtime::Handle>,
        ages: Option<AgeCaps>,
        metrics: Option<crate::metrics::MetricSinks>,
    ) -> Arc<Self> {
        Arc::new(Self {
            rng,
            principals,
            runtime,
            ages,
            metrics,
        })
    }

    /// The RNG alone, with the session step alone and no runtime: a
    /// detached handle's.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn of_rng(rng: Arc<dyn SecureRng>) -> Arc<Self> {
        Self::new(rng, PrincipalSteps::session_only(), None, None, None)
    }
}

/// Mutable inner state of a session for a single request.
pub(crate) struct SessionInner {
    /// The session this request runs under. Replaced in place by
    /// state-transition methods that require a post-rotation session to be
    /// visible to the handler (so handler code that registers the session in
    /// `SessionRegistry` names the one the client will actually carry on its
    /// next request).
    pub(crate) session: CookieSession,
    /// The typed session payload.
    pub data: HeldData,
    /// The person at the browser when this request began, for whom its
    /// device was resolved. `None` when the request began with nobody
    /// signed in.
    pub(crate) device_resolved_for: Option<UserId>,
    /// Set when the request presented the cookie of a session bound to a
    /// device key without a proof of it, and so runs as the guest `data`
    /// began as.
    pub(crate) missing_key_proof: Option<crate::device_key::MissingKeyProof>,
    /// Set to `true` when any field of `data` is changed; triggers a save on response.
    pub(crate) modified: bool,
    /// Set to `true` when something needs this session to exist beyond the
    /// request even though its payload is unchanged: the CSRF layer minted a
    /// token bound to the id, or a handler read the id to key something on it.
    /// A request that arrived without a session cookie persists its fresh
    /// session and sets a cookie only when this or `modified` is set; any
    /// modification implies it.
    pub(crate) needs_persist: bool,
    /// Set to `true` when the session id has been cycled (or must be cycled
    /// even though the payload is unchanged, e.g. binding-mismatch reset).
    /// Triggers a `store.cycle(pre_cycle, session, ...)` on response.
    pub(crate) regenerate: bool,
    /// The key of the session this request started under, captured the
    /// first time a state-transition mints a new one. The layer reads this
    /// on the way out so it knows which row to invalidate when calling
    /// [`SessionStore::cycle`](crate::session::store::SessionStore::cycle)
    /// and which registry entry to move. `None` means no rotation happened;
    /// `session` is unchanged from request entry.
    pub(crate) pre_cycle: Option<crate::session::id::SessionKey>,
    /// The binding fingerprint of the current request; `None` without a
    /// binding.
    ///
    /// Set by the layer before the handler runs, on every request of a layer
    /// with a binding. The extractor methods that move the session out of
    /// `Guest` (identifying, the start of a login, a workflow step,
    /// authentication) apply this immediately
    /// ([`bind_fingerprint`](Self::bind_fingerprint)), ensuring the
    /// fingerprint is bound before the response leaves the server.
    pub(crate) pending_fingerprint: Option<String>,
    /// What the custom data is held to, at the call that edits it: the
    /// layer's cap and what its store's row can hold.
    pub(crate) custom_limits: CustomLimits,
    /// Custom data this request set was lost to those limits when a write of
    /// the session merged a concurrent request's, or the response's own write
    /// cleared what an earlier configuration stored: the session is not
    /// stored as the request left it, whatever is written after.
    pub(crate) custom_lost: bool,
    /// What the layer's handles share: the RNG of the ids minted by
    /// [`rotate_id`](Self::rotate_id) (the layer's own, so a seeded RNG
    /// drives every id) and the principal steps.
    pub(crate) shared: Arc<HandleShared>,
    /// Where the session is stored, for the compare-and-swap that makes a
    /// consumed value single-use across requests. `None` for a handle built
    /// without a layer, whose values live in memory only.
    pub(crate) consume: Option<ConsumeTarget>,
    /// The registry entries of this session, as far as this request knows
    /// them, and the registry that holds them.
    pub(crate) entries: EntryLedger,
    /// Who settles the registry entries once the session is written.
    pub(crate) settled_by: SettledBy,
    /// A handler found that the registry no longer holds the stored session
    /// and asked the layer to end it: the record of that ending, for which
    /// the finish claims the row, tells the sink and removes the row.
    pub(crate) owed_ending: Option<LayerSessionEnded>,
    /// The session the client's cookie names, when the session store, the
    /// registry or the judge of its device key's proof did not answer. The
    /// request runs under a guest of its own, which is never stored: the
    /// client goes on with the session this names, which stays as it was.
    pub(crate) unverified: Option<UncheckedSession>,
    /// How far the sign-in this request made has come.
    pub(crate) sign_in: SignIn,
    /// The claim this request has on the stored row, as the one that
    /// finishes the login on it.
    pub(crate) login_claim: Option<LoginClaim>,
    /// Whether the session this request arrived with is still its to write.
    pub(crate) arrived: Arrived,
}

/// The session a request arrived with, as far as the request may write it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrived {
    /// It is this request's to write.
    Carried,
    /// It is another request's to finish ([`SessionInner::let_go`]), and this
    /// one has none: the finish stores a login the handler begins since under
    /// an id of its own, and nothing less.
    LetGo,
    /// As [`LetGo`](Self::LetGo), and the handler required the session it has
    /// since to be stored: the finish stores it, whatever it holds.
    Replaced,
}

/// Who moves and removes the registry entries of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettledBy {
    /// No layer stands behind the handle: the service does, at once.
    Service,
    /// The finish of the layer, in the registry the service named: the layer
    /// was built without one.
    Finish,
    /// The finish of the layer, in the layer's own registry.
    LayerRegistry,
}

/// How far the sign-in a request made has come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignIn {
    /// The request signed nobody in, or the sign-in was taken back.
    None,
    /// The login's last checks and its audit row are still to come. A login
    /// whose future is dropped here stays so, and the finish stores a guest in
    /// place of a login nothing records.
    Unrecorded,
    /// The audit row of the login is being written, and names this key: when
    /// the login's future is dropped here, nobody knows whether it was. The
    /// finish stores a guest and records the ending of the session the row may
    /// name.
    Recording(SessionKey),
    /// The audit row of the login is written, and names this key.
    Recorded(SessionKey),
    /// The handler gave the login up: the finish took it back.
    GivenUp,
}

/// What is to be recorded of a sign-in that was given up.
#[derive(Default)]
pub(crate) struct GivenUp {
    /// The ending of the sign-in, when its own row may have been written.
    pub(crate) sign_in: Option<LayerSessionEnded>,
    /// The ending of the session somebody was signed in on before, a step-up's
    /// among them, once this request has retired its row.
    pub(crate) before: Option<LayerSessionEnded>,
}

/// The stored row of a session, as far as a handler-time consumption needs it.
#[derive(Clone)]
pub(crate) struct ConsumeTarget {
    pub(crate) store: Arc<dyn SwapStore>,
    /// Lifetime given to a row written by a consumption.
    pub(crate) ttl: Duration,
    /// The row as this request last saw it stored: as loaded (the request
    /// arrived with a session the layer trusted), then as each write of this
    /// request left it; `None` for a fresh guest. The row lives under the id
    /// the session held at request entry, whatever rotation happened since.
    /// A write that finds the row changed by a concurrent request merges this
    /// request's changes onto the stored row with this as the base (see
    /// [`swap_merging`]), so it must move forward with every write: a value
    /// a merge brought in from another request is not this request's change.
    pub(crate) loaded: Option<HeldData>,
}

impl SessionHandle {
    /// A handle over `inner`, with no workload answer kept yet.
    pub(crate) fn new(inner: SessionInner) -> Self {
        Self(Arc::new(HandleState {
            session: RwLock::new(inner),
            workloads: tokio::sync::OnceCell::new(),
            must_persist: AtomicBool::new(false),
            persisted: AtomicBool::new(false),
            left_unverified: AtomicBool::new(false),
            drops_client_cookie: AtomicBool::new(false),
        }))
    }

    /// What the layer this session runs under shares with its handles.
    pub(crate) async fn shared(&self) -> Arc<HandleShared> {
        self.0.read().await.shared.clone()
    }

    /// The answer the workload steps give for this request: `resolve`'s,
    /// run by the first reader and kept for the later ones.
    pub(crate) async fn workload_answer<F, Fut>(&self, resolve: F) -> WorkloadAnswer
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = WorkloadAnswer>,
    {
        self.0.workloads.get_or_init(resolve).await.clone()
    }

    /// Record that this session must outlive the request: see
    /// [`SessionInner::needs_persist`].
    pub(crate) async fn mark_needs_persist(&self) {
        self.0.write().await.needs_persist = true;
    }

    /// Require that the session be stored as this request leaves it: see
    /// [`AuthSession::must_persist`](crate::session::extractor::AuthSession::must_persist).
    /// A session the request would not store otherwise (a fresh guest it
    /// did not change) is stored.
    pub(crate) async fn require_persisted(&self) {
        self.0.must_persist.store(true, Ordering::SeqCst);
        let mut guard = self.0.write().await;
        guard.needs_persist = true;
        // A session of the request's own from here on, if it had let one go.
        if guard.arrived == Arrived::LetGo {
            guard.arrived = Arrived::Replaced;
        }
    }

    /// Whether the request's session could not be checked: see
    /// [`SessionInner::unverified`].
    pub(crate) async fn is_unverified(&self) -> bool {
        self.0.read().await.unverified.is_some()
    }

    /// Have the response take the session cookie from the client.
    pub(crate) fn drop_client_cookie(&self) {
        self.0.drops_client_cookie.store(true, Ordering::SeqCst);
    }

    /// Whether the response takes the session cookie from the client.
    pub(crate) fn drops_client_cookie(&self) -> bool {
        self.0.drops_client_cookie.load(Ordering::SeqCst)
    }

    /// Record that the finish stored nothing, as the request's session could
    /// not be checked.
    pub(crate) fn note_left_unverified(&self) {
        self.0.left_unverified.store(true, Ordering::SeqCst);
    }

    /// Record that the finish stored the session as the request left it.
    pub(crate) fn note_persisted(&self) {
        self.0.persisted.store(true, Ordering::SeqCst);
    }

    /// Record that the session the finish stored was ended after all: the
    /// registry did not hold it, or could not.
    pub(crate) fn note_ended(&self) {
        self.0.persisted.store(false, Ordering::SeqCst);
    }

    /// The response that takes the handler's place when the handler
    /// required the session to be stored and the finish did not store it
    /// as the request left it (or never ran): an empty 500, logged at
    /// `error`, or, where the request's session could not be checked, an
    /// empty 503 with a `Retry-After`. `None` when no write was required, or
    /// the required one was made.
    pub(crate) fn lost_required_write<B: Default>(&self) -> Option<axum::http::Response<B>> {
        if !self.0.must_persist.load(Ordering::SeqCst) || self.0.persisted.load(Ordering::SeqCst) {
            return None;
        }
        if self.0.left_unverified.load(Ordering::SeqCst) {
            tracing::warn!(
                target: "axess::session",
                "the handler required its session to be stored, and the request's session could \
                 not be checked; answering 503 in place of the handler's response"
            );
            return Some(crate::unavailable::empty());
        }
        tracing::error!(
            target: "axess::session",
            "the handler required its session to be stored as the request left it, and the \
             session layer could not store it; answering 500 in place of the handler's response"
        );
        let mut response = axum::http::Response::new(B::default());
        *response.status_mut() = axum::http::StatusCode::INTERNAL_SERVER_ERROR;
        Some(response)
    }
}

impl SessionInner {
    /// Bind the session to this request's fingerprint when it has none. The
    /// pending one stays: a session cleared after it was bound, and logged
    /// in to again in the same request, is bound again.
    pub(crate) fn bind_fingerprint(&mut self) {
        if self.data.fingerprint.is_none() {
            self.data.fingerprint = self.pending_fingerprint.clone();
        }
    }

    /// Remove `key` from the custom bag and return its value, so that of any
    /// number of requests holding the same session exactly one gets it.
    ///
    /// A value held in memory only (a guest session nothing has stored yet,
    /// or a handle without a layer) is simply removed. For a stored session
    /// the removal is first written to the store as a compare-and-swap on the
    /// session's revision: the request that wins gets the value. One that
    /// loses re-reads the row: when the value is already gone it gets `None`;
    /// when a concurrent write left it in place, the value handed out is the
    /// one stored now (never the copy this request loaded, which another
    /// request may have taken and replaced), or the one this request set over
    /// it, and the retry writes the stored
    /// row with this request's own changes merged on top, so the concurrent
    /// write is kept. A store that cannot answer, or a session ended
    /// meanwhile, gives `None`: failing closed means a one-shot ceremony has
    /// to be started again, never that it runs twice.
    pub(crate) async fn consume_custom(&mut self, key: &str) -> Option<serde_json::Value> {
        let value = self.data.custom.as_object_mut()?.remove(key)?;
        self.modified = true;
        // Every write of this request's data holds only what holds for the
        // person at the browser now, as the response's own write does.
        self.drop_not_in_force();
        let Some(ConsumeTarget {
            store,
            ttl,
            loaded: Some(base),
        }) = self.consume.clone()
        else {
            return Some(value);
        };
        // Once the id has rotated, the row under the id the request arrived
        // with is retired and an attacker may know that id: it gets only the
        // removal, on the row as loaded, never this request's data (a login
        // would sit in it). The response stores the data under the new id.
        let rotated = self.pre_cycle.is_some();
        let removal;
        let (local, expected) = if rotated {
            let mut only_removal = (*base).clone();
            let present = only_removal
                .custom
                .as_object_mut()
                .is_some_and(|c| c.remove(key).is_some());
            if !present {
                // Not stored: the value was set by this request.
                return Some(value);
            }
            removal = only_removal;
            (&removal, base.revision)
        } else {
            (&*self.data, self.data.revision)
        };
        let mut taken = Some(value);
        let held = self.pre_cycle.unwrap_or(*self.session.key());
        let swap = Swap {
            row: &held,
            base: Some(&base),
            local,
            expected,
            ttl,
            limits: self.custom_limits,
        };
        // A conflict reads the row again: the value handed out is the one
        // stored now, and none at all when a concurrent request took it. One
        // this request put over the value it loaded stays the one handed out
        // while the row still holds that value.
        let replaced = base
            .custom
            .get(key)
            .filter(|held| taken.as_ref() != Some(held));
        let own = taken.clone();
        let outcome = swap_merging(&*store, swap, |fresh| {
            taken = fresh.custom.as_object_mut().and_then(|c| c.remove(key));
            if replaced.is_some() && taken.as_ref() == replaced {
                taken.clone_from(&own);
            }
            taken.is_some()
        })
        .await;
        match outcome {
            // Custom data a lower cap cleared here is gone from what the
            // handler goes on from, and no loss of what it leaves.
            Ok(Swapped::Written {
                merged: written, ..
            }) => {
                self.custom_lost |= written.custom_lost;
                let written = HeldData::from(written.data);
                if rotated {
                    // The retry merged a concurrent write into `written`.
                    // This request's data, which the response stores under
                    // the new id, learns only what a concurrent request took
                    // (or a value another request consumed would come back),
                    // never what it added: the retired id may be known to an
                    // attacker.
                    let merged =
                        merge_rotating_within(&base, &self.data, &written, self.custom_limits);
                    self.custom_lost |= merged.custom_lost;
                    self.data = merged.data.into();
                } else {
                    self.data = written.clone();
                }
                if let Some(target) = self.consume.as_mut() {
                    target.loaded = Some(written);
                }
                taken
            }
            Ok(Swapped::Gone | Swapped::Conflict | Swapped::Declined) => None,
            Err(e) => {
                note_lost_write(
                    self.shared.metrics.as_ref(),
                    &*e,
                    "consuming session state failed; the value is not handed out",
                );
                None
            }
        }
    }

    /// A guest's handle with no layer behind it: a freshly minted session,
    /// default data, no flags, no fingerprint, the default custom-data cap
    /// and no store. A test names the fields it sets and takes the rest
    /// from here, so a field added to the handle is added in one place.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn detached(rng: Arc<dyn SecureRng>) -> Self {
        Self {
            session: CookieSession::mint(&*rng),
            data: HeldData::default(),
            device_resolved_for: None,
            missing_key_proof: None,
            modified: false,
            needs_persist: false,
            regenerate: false,
            pre_cycle: None,
            pending_fingerprint: None,
            custom_limits: CustomLimits::cap(crate::session::config::DEFAULT_MAX_CUSTOM_BYTES),
            custom_lost: false,
            shared: HandleShared::of_rng(rng),
            consume: None,
            entries: EntryLedger::default(),
            settled_by: SettledBy::Service,
            owed_ending: None,
            unverified: None,
            sign_in: SignIn::None,
            login_claim: None,
            arrived: Arrived::Carried,
        }
    }

    /// [`detached`](Self::detached) for a request whose session could not be
    /// checked.
    #[cfg(test)]
    pub(crate) fn detached_unverified() -> Self {
        Self {
            unverified: Some(UncheckedSession {
                key: SessionKey::of(&axess_identity::testing::session("unverified")),
                user: None,
            }),
            ..Self::detached(Arc::new(axess_rng::SystemRng))
        }
    }

    /// End the session through the layer: the handle becomes a guest's at
    /// once, as `AuthSession::clear` makes it, and the record names the
    /// session as it stood.
    ///
    /// With a loaded row behind the handle the record names the key that row
    /// lives under (the key the request arrived with, whatever was rotated
    /// since); it is owed to the finish, which ends the row through the
    /// ending protocol, and the answer is `None`. Otherwise (a fresh session,
    /// or a handle no layer built) the record names the key the registry
    /// holds the session under, as far as the handle knows, and is returned
    /// for the caller's own sink. A session that was not signed in has no
    /// record.
    ///
    /// `registry` is the caller's: the finish removes the entries of the
    /// session it ended from there when the layer has no registry.
    pub(crate) fn end_through_layer(
        &mut self,
        reason: SessionEndReason,
        registry: Option<Arc<dyn SessionRegistryHandle>>,
    ) -> Option<LayerSessionEnded> {
        let behind = self
            .consume
            .as_ref()
            .is_some_and(|target| target.loaded.is_some());
        let named = if behind {
            self.pre_cycle.unwrap_or(*self.session.key())
        } else {
            self.registered_key()
        };
        let record = ended_record(&self.data, named, reason);
        self.become_guest();
        let record = record?;
        self.entries.note_registry(registry);
        if behind {
            self.owed_ending = Some(record);
            return None;
        }
        Some(record)
    }

    /// Put a guest in the session's place, under an id of its own.
    pub(crate) fn become_guest(&mut self) {
        self.data = HeldData::default();
        self.sign_in = SignIn::None;
        self.modified = true;
        self.rotate_id();
    }

    /// Take back a sign-in whose handler gave up before its audit row was
    /// written, and answer what is to be recorded of it. The guest keeps the id
    /// the sign-in minted, which the response's CSRF token names already. What
    /// the session was before is not brought back: the handler may have ended
    /// it itself.
    pub(crate) fn settle_given_up(&mut self) -> GivenUp {
        let named = match self.sign_in {
            SignIn::Unrecorded => None,
            SignIn::Recording(key) => Some(key),
            SignIn::None | SignIn::Recorded(_) | SignIn::GivenUp => return GivenUp::default(),
        };
        if self.data.auth_state.signed_in().is_none() {
            return GivenUp::default();
        }
        tracing::warn!("a login was given up before it was recorded; the session ends");
        let reason = SessionEndReason::RotationFailed;
        let sign_in = named.and_then(|key| ended_record(&self.data, key, reason));
        let stored = self.consume.as_ref().and_then(|row| row.loaded.as_deref());
        let key = self.pre_cycle.unwrap_or(*self.session.key());
        let before = stored.and_then(|row| ended_record(row, key, reason));
        self.data = HeldData::default();
        self.modified = true;
        self.sign_in = SignIn::GivenUp;
        GivenUp { sign_in, before }
    }

    /// [`settle_given_up`](Self::settle_given_up) for a handle no layer stands
    /// behind, whose sign-in was dropped before it stood: no finish comes to do
    /// it, nor to dispose of the entries. Answers the endings to record: of a
    /// sign-in whose own row may have been written, and `before`, of the session
    /// it replaced. None when the sign-in was not there to give up.
    pub(crate) fn give_up_sign_in(
        &mut self,
        before: Option<LayerSessionEnded>,
    ) -> [Option<LayerSessionEnded>; 2] {
        let given_up = self.settle_given_up();
        self.entries.give_up();
        let before = before.filter(|_| self.sign_in == SignIn::GivenUp);
        [given_up.sign_in, before]
    }

    /// Leave the session to another request that carries it: from here on this
    /// one is as a request that arrived without a session. The finish leaves
    /// the row and its registry entry alone and sets no cookie, unless the
    /// handler begins a login or a workflow afterwards, or requires the session
    /// to be stored: that one is stored under an id of its own. Anything less (a
    /// note for the next page) is dropped, since its cookie would take the place
    /// of the one the other request sets. Written as `AuthSession::clear` writes it,
    /// the guest would take the row from under the request that holds it.
    /// Entries this request made itself are still its own to remove.
    pub(crate) fn let_go(&mut self) {
        self.data = HeldData::default();
        self.session = CookieSession::mint(&*self.shared.rng);
        self.pre_cycle = None;
        self.regenerate = false;
        self.modified = false;
        self.entries.forget_stored();
        self.sign_in = SignIn::None;
        self.login_claim = None;
        if let Some(target) = self.consume.as_mut() {
            target.loaded = None;
        }
        self.arrived = Arrived::LetGo;
    }

    /// Whether the request left its session to another one and has put
    /// nothing in its place: its response says nothing of a session.
    pub(crate) fn has_none(&self) -> bool {
        self.arrived == Arrived::LetGo
            && self.sign_in == SignIn::None
            && self.data.auth_state.is_guest()
    }

    /// The key the registry holds the session under, when this request
    /// knows one for `user`.
    pub(crate) fn held_for(&self, user: &UserId) -> Option<SessionKey> {
        self.entries.held_for(user)
    }

    /// The key of the session the client's next request presents, as far as
    /// this request decides it: the session's own, or, where the session
    /// could not be checked, the one the client keeps
    /// ([`unverified`](Self::unverified)).
    pub(crate) fn client_key(&self) -> SessionKey {
        self.unverified
            .map_or(*self.session.key(), |session| session.key)
    }

    /// The key a registry check of this request asks for: the registered
    /// key while its user is the one signed in (authenticated, or in a
    /// step-up), else the session's own key.
    pub(crate) fn registered_key(&self) -> SessionKey {
        self.data
            .auth_state
            .signed_in()
            .and_then(|signed_in| self.held_for(signed_in.user_id))
            .unwrap_or(*self.session.key())
    }

    /// The device this session names while it holds for the person at its
    /// browser: the one judgement every reader of the session's device
    /// asks (`SessionData::device_in_force` with
    /// [`device_resolved_for`](Self::device_resolved_for)).
    pub(crate) fn device_in_force(&self) -> Option<DeviceId> {
        self.data.device_in_force(self.device_resolved_for.as_ref())
    }

    /// Drop from the data what does not hold for the person at the browser
    /// now: a key binding made for another person, and a device resolved
    /// for another person. Run before every write of this request's data.
    pub(crate) fn drop_not_in_force(&mut self) {
        if self.data.binding_is_stale() {
            self.data.key_binding = None;
        }
        if self.data.device_is_stale(self.device_resolved_for.as_ref()) {
            self.data.device_id = None;
        }
    }

    /// Mint a new session, swap it into `self.session`, and stash the old
    /// one in `pre_cycle` (idempotent: only stashes the very first time).
    /// Sets `regenerate = true` so the layer knows to call `store.cycle` on
    /// the way out instead of `store.save`.
    pub(crate) fn rotate_id(&mut self) {
        let new = CookieSession::mint(&*self.shared.rng);
        if self.pre_cycle.is_none() {
            self.pre_cycle = Some(*self.session.key());
        }
        self.session = new;
        self.regenerate = true;
    }

    /// Whether [`set_custom_value`](Self::set_custom_value) would take
    /// `value` under `key`. Changes nothing.
    pub(crate) fn has_room_for(&self, key: &str, value: &serde_json::Value) -> bool {
        let past = self.custom_limits.refusal_with(&self.data, key, value);
        past.is_none()
    }

    /// [`AuthSession::set_custom`](crate::session::AuthSession::set_custom)
    /// for a caller that already holds the session's write lock, so the
    /// write lands in the same critical section as a state change it belongs
    /// with.
    pub(crate) fn set_custom_value(&mut self, key: String, value: serde_json::Value) -> bool {
        // The bag is an object; one that was stored as another JSON type is
        // replaced by an empty object, as `mutate_custom` does, rather than
        // indexed (which panics on an array or a scalar).
        if !self.data.custom.is_object() {
            self.data.custom = serde_json::Value::Object(serde_json::Map::new());
        }
        // Apply the change, measure the bag, and take the change back when
        // the session could not be stored with it.
        let prev = self.data.custom.get(&key).cloned();
        self.data.custom[key.clone()] = value;
        if let Some(past) = self.custom_limits.refusal(&self.data) {
            match prev {
                Some(v) => self.data.custom[key] = v,
                None => {
                    if let Some(obj) = self.data.custom.as_object_mut() {
                        obj.remove(&key);
                    }
                }
            }
            tracing::warn!(
                measure = past.measure,
                size = past.size,
                max = past.max,
                "set_custom rejected; the session could not be stored with it"
            );
            return false;
        }
        self.modified = true;
        true
    }
}

mod claim;
pub(crate) use claim::Claimed;
#[cfg(test)]
mod claim_answer_tests;
#[cfg(test)]
mod consume_tests;
