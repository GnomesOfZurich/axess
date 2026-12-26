//! Tower middleware service that runs the per-request session lifecycle.
//!
//! [`SessionService`] is the concrete `tower::Service` a session assembly
//! wraps its routes in, through [`SessionsLayer`]. Its `call` method
//! coordinates the four lifecycle steps: load → device-resolve →
//! handler → finalize, then emits the response cookie.

#[cfg(feature = "device")]
use crate::device::resolver::{DeviceResolution, ErasedDeviceResolver, ResolveContext};
use crate::session::binding::{BindingRequest, SessionBinding};
use crate::session::config::SessionConfig;
use crate::session::layer::SessionsLayer;
#[cfg(feature = "device-keys")]
use crate::session::layer::device_keys;
use crate::session::layer::entries::{EntryLedger, RowFate};
use crate::session::layer::handle::{
    Arrived, ConsumeTarget, HandleShared, SessionHandle, SessionInner, SettledBy, SignIn,
};
use crate::session::layer::lifecycle::ending::join_step;
use crate::session::layer::lifecycle::{
    FinalizeOutcome, Fingerprints, LoadPolicy, Reporting, Settled, UncheckedBinding,
    apply_session_cookie, end_signed_out_rows, entries_left, finalize_session, load_session,
    record_ending, release_entries, settle_registry,
};
use crate::session::layer::signing::SigningKeyRing;
use crate::session::store::{SessionRegistryHandle, SessionStore};
use axum::{body::Body, http::Request, response::Response};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tower::{Layer, Service};
use tracing::Instrument;

/// Tower service wrapping an inner service with session management: what
/// [`SessionsLayer`] wraps a session assembly's routes in.
#[derive(Clone)]
pub(crate) struct SessionService<S, Inner> {
    inner: Inner,
    store: S,
    signing_keys: Arc<SigningKeyRing>,
    /// Shared with [`Sessions`] via `Arc` to keep
    /// `Layer::layer` and per-request `Service::call` cloning cheap.
    config: Arc<SessionConfig>,
    binding: Option<Arc<dyn SessionBinding>>,
    metrics: Option<crate::metrics::MetricSinks>,
    /// The RNG, the principal steps and the runtime, shared with every
    /// handle.
    shared: Arc<HandleShared>,
    clock: Arc<dyn axess_clock::Clock>,
    registry: Option<Arc<dyn SessionRegistryHandle>>,
    unknown_liveness: crate::session::layer::UnknownLiveness,
    audit: Arc<dyn crate::session::layer::SessionEndAudit>,
    websocket_origins: Arc<[Arc<str>]>,
    #[cfg(feature = "device")]
    device_resolver: Option<Arc<dyn ErasedDeviceResolver>>,
    /// `Some` when device keys are enforced.
    #[cfg(feature = "device-keys")]
    key_gate: Option<Arc<device_keys::KeyGate>>,
    /// What this layer does with a row bound to a device key that it cannot
    /// hold to the key.
    unchecked_binding: Arc<UncheckedBinding>,
}

/// Request extension marking a request that arrived without a session the
/// layer could trust, so the session it runs under is a fresh guest that
/// exists only in memory until something asks for it to be stored. The CSRF
/// layer reads it to avoid storing a session for traffic that never uses one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FreshSession;

/// The binding fingerprint pair of a request, computed before the request is
/// moved. `(current, previous)`: `previous` is only `Some` when a rotation
/// window is active. The pair is threaded into `load_session` so verification
/// can fall back to the previous key and re-store the fingerprint under the
/// current key.
///
/// A request the binding yields no material for is bound to a fixed
/// value that stands for "no material": a session that logged in
/// without it stays bound to that, and a replay that does present
/// material fails the comparison instead of skipping it.
///
/// The binding is handed the request's headers and the client address the
/// edge resolved: [`NoAddress`] for a request that does not carry the
/// address, which is refused rather than bound to none.
fn request_fingerprints(
    binding: Option<&dyn SessionBinding>,
    signing_keys: &SigningKeyRing,
    req: &Request<Body>,
) -> Result<(Option<String>, Option<String>), NoAddress> {
    let Some(binding) = binding else {
        return Ok((None, None));
    };
    let address = crate::client_address::Resolved::of(req.extensions()).ok_or(NoAddress)?;
    let material = binding
        .extract(&BindingRequest::new(req.headers(), address))
        .unwrap_or_else(|| crate::session::binding::NO_BINDING_MATERIAL.to_vec());
    let (curr, prev) = signing_keys.compute_binding_fingerprints(&material);
    Ok((Some(curr), prev))
}

/// A request that reached a session layer with a binding without the
/// address the stack's edge resolves: a layer between the edge and the
/// session layer rebuilt it without its extensions.
struct NoAddress;

/// Whether `req` may proceed past the WebSocket Origin rule: anything that is
/// not an upgrade, an upgrade from an allowed origin when there is an
/// allow-list, and otherwise an upgrade from the request's own host.
fn websocket_origin_admitted(req: &Request<Body>, allowed: &[Arc<str>], secure: bool) -> bool {
    use crate::middleware::csrf::{
        is_websocket_upgrade, origin_is_own_host, origin_matches_allowed,
    };
    if !is_websocket_upgrade(req) {
        return true;
    }
    if allowed.is_empty() {
        origin_is_own_host(req, secure)
    } else {
        origin_matches_allowed(req, allowed)
    }
}

impl<S, Inner> Layer<Inner> for SessionsLayer<S>
where
    S: SessionStore + Clone,
{
    type Service = SessionService<S, Inner>;

    fn layer(&self, inner: Inner) -> Self::Service {
        // The configuration was checked and resolved when the assembly
        // applied the sessions.
        let this = &self.sessions;
        let config = this.config.clone();
        // A key service comes with a device resolver: an assembly held to
        // device keys takes only sessions that have one.
        #[cfg(feature = "device-keys")]
        let session_ttl = config.ttl;
        SessionService {
            inner,
            store: this.store.clone(),
            signing_keys: this.signing_keys.clone(),
            config,
            clock: this.clock.clone(),
            registry: this.registry.clone(),
            unknown_liveness: this.unknown_liveness,
            audit: this.audit.clone(),
            websocket_origins: this.websocket_origins.clone(),
            binding: this.binding.clone(),
            metrics: this.metrics.clone(),
            shared: self.shared.clone(),
            #[cfg(feature = "device")]
            device_resolver: this.device_resolver.clone(),
            #[cfg(feature = "device-keys")]
            // A session the gate ends is ended as the load ends one: through
            // the same audit sink, its claim written for the session's TTL.
            key_gate: this.device_keys.clone().and_then(|keys| {
                let ending = device_keys::LayerEnding {
                    audit: this.audit.clone(),
                    ttl: session_ttl,
                    registry: this.registry.clone(),
                };
                let (ring, same_site) = (&this.signing_keys, this.config.same_site);
                device_keys::KeyGate::new(keys, ring, this.clock.clone(), same_site, ending)
            }),
            // A key service whose policy is `Off` is the one way to say that
            // bound sessions are served as bearer sessions.
            #[cfg(feature = "device-keys")]
            unchecked_binding: Arc::new(UncheckedBinding::new(match &this.device_keys {
                Some(_) => None,
                None => Some(
                    "this session layer's assembly mounts no device keys \
                     (device_keys(..) on the session assembly)",
                ),
            })),
            #[cfg(not(feature = "device-keys"))]
            unchecked_binding: Arc::new(UncheckedBinding::new(Some(
                "this build has no `device-keys` feature",
            ))),
        }
    }
}

impl<S, Inner> SessionService<S, Inner> {
    /// [`websocket_origin_admitted`] for this service's allow-list, logging
    /// a refusal and counting it on the request-guard sink.
    ///
    /// A WebSocket upgrade is a GET a browser sends with the session cookie
    /// from any site, so its Origin is checked before the session is read: a
    /// socket route outside the CSRF layer is covered too.
    fn websocket_admitted(&self, req: &Request<Body>) -> bool {
        let admitted = websocket_origin_admitted(req, &self.websocket_origins, self.config.secure);
        if !admitted {
            tracing::warn!(
                route = %crate::logged_route::logged_route(req.extensions()),
                "session: WebSocket upgrade refused, Origin is not an allowed origin or the \
                 request's own host"
            );
            if let Some(m) = &self.metrics {
                m.guard
                    .csrf_rejected(crate::metrics::CsrfRefusal::WebSocketOrigin);
            }
        }
        admitted
    }

    /// What the request must pass before its session is read, and the
    /// binding fingerprints it carries: the WebSocket Origin rule, refused
    /// with 403, and the client address a binding is handed, whose absence
    /// is refused with 500 and an error line.
    fn admit(
        &self,
        req: &Request<Body>,
    ) -> Result<(Option<String>, Option<String>), axum::http::StatusCode> {
        if !self.websocket_admitted(req) {
            return Err(axum::http::StatusCode::FORBIDDEN);
        }
        request_fingerprints(self.binding.as_deref(), &self.signing_keys, req).map_err(
            |NoAddress| {
                tracing::error!(
                    target: "axess::session",
                    "a session binding found no client address from the stack's edge: a layer \
                     between the edge and the session layer rebuilt the request without its \
                     extensions; answering 500"
                );
                axum::http::StatusCode::INTERNAL_SERVER_ERROR
            },
        )
    }
}

/// An empty response with `status`.
fn empty<B: Default>(status: axum::http::StatusCode) -> Response<B> {
    let mut response = Response::new(B::default());
    *response.status_mut() = status;
    response
}

impl<S, Inner, ResBody> Service<Request<Body>> for SessionService<S, Inner>
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    Inner: Service<Request<Body>, Response = Response<ResBody>> + Clone + Send + 'static,
    Inner::Future: Send + 'static,
    Inner::Error: Send + 'static,
    ResBody: Default + Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = Inner::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        // The Origin of a WebSocket upgrade, and the address a binding is
        // handed, are checked before the session is read.
        let (current_fingerprint, previous_fingerprint) = match self.admit(&req) {
            Ok(fingerprints) => fingerprints,
            Err(status) => return Box::pin(async move { Ok(empty(status)) }),
        };
        let (store, config) = (self.store.clone(), self.config.clone());
        let signing_keys = self.signing_keys.clone();
        let bound = self.binding.is_some();
        let metrics = self.metrics.clone();
        let (shared, clock) = (self.shared.clone(), self.clock.clone());
        let registry = self.registry.clone();
        let (unknown_liveness, audit) = (self.unknown_liveness, self.audit.clone());
        #[cfg(feature = "device")]
        let device_resolver = self.device_resolver.clone();
        #[cfg(feature = "device-keys")]
        let key_gate = self.key_gate.clone();
        let unchecked = self.unchecked_binding.clone();

        // Clone inner *before* the async block; required by tower's contract.
        let mut inner = self.inner.clone();
        std::mem::swap(&mut inner, &mut self.inner);

        Box::pin(async move {
            // 1. Load session; cookie verify, store load, fingerprint check, fresh-mint.
            let load = load_session(
                &store,
                &signing_keys,
                &config,
                req.headers(),
                Fingerprints {
                    current: current_fingerprint.as_deref(),
                    previous: previous_fingerprint.as_deref(),
                },
                &*shared.rng,
                &LoadPolicy {
                    registry: registry.as_ref(),
                    unknown: unknown_liveness,
                    clock: &*clock,
                    metrics: metrics.as_ref(),
                    audit: &audit,
                },
            )
            .await;

            // 1b. Hold the session to its device key (see `device_keys`).
            #[cfg(feature = "device-keys")]
            let load =
                device_keys::admit(key_gate.as_ref(), load, &mut req, &store, &*shared.rng).await;
            let load = load.refuse_unchecked_binding(&unchecked, &*shared.rng);

            // 1c. Resolve the device (best-effort; see `resolve_device`). The
            //     session is modified iff the resolved id differs from the loaded.
            #[cfg(feature = "device")]
            let (load, device_changed, device_cookie) = {
                let resolved = resolve_device(load, req, device_resolver).await;
                req = resolved.request;
                (resolved.load, resolved.changed, resolved.cookie)
            };
            #[cfg(not(feature = "device"))]
            let device_changed = false;

            // 2. Insert SessionHandle into request extensions. With a binding,
            //    pass the pre-computed fingerprint so the extractor applies it
            //    to a session that has none when it leaves Guest: also to one
            //    that arrived bound and was cleared by the handler since.
            let pending_fp = current_fingerprint.clone().filter(|_| bound);

            let stored = load.stored;
            #[cfg(feature = "device-keys")]
            let due = device_keys::OfferDue::before(&load.data, device_changed);
            let inner_state = seed_session_state(
                load,
                (device_changed, registry),
                pending_fp,
                &config,
                shared.clone(),
                Arc::new(store.clone()),
            );
            let handle = SessionHandle::new(inner_state);
            req.extensions_mut().insert(handle.clone());
            if !stored {
                req.extensions_mut().insert(FreshSession);
            }

            // 3. Call the inner service. The finalize is owed to the session
            //    whatever becomes of this future (see `FinishGuard`).
            let finish = Finish {
                store,
                config: config.clone(),
                metrics,
                clock,
                shared,
                unknown_liveness,
                audit,
                handle: handle.clone(),
                stored,
                #[cfg(feature = "device-keys")]
                key_binding: key_gate.clone(),
            };
            let mut owed = FinishGuard::new(finish);
            let response = inner.call(req).await;
            let Some(finish) = owed.finish.take() else {
                return response;
            };
            let mut response = match response {
                Ok(response) => response,
                // The guard is gone, so run the finish here, and wait for it,
                // before returning the handler's error: the session is stored
                // by the time the caller sees it. An error carries no
                // headers, so a cookie this request issued (a new device
                // token) cannot ride it; the next request is issued one
                // again.
                Err(error) => {
                    finish_in_task(finish, &handle).await;
                    return Err(error);
                }
            };

            // 4 + 5. Finalize in a task of its own; set the cookie only when it changed.
            let (outcome, registered) = finish_answering(finish, &handle, &mut response).await;
            apply_session_cookie(
                &signing_keys,
                &config,
                &outcome,
                (registered, handle.drops_client_cookie()),
                response.headers_mut(),
            );
            #[cfg(feature = "device-keys")]
            device_keys::offer(key_gate.as_deref(), &handle, &outcome, due, &mut response).await;

            // A device token issued by this request reaches the browser in
            // its own cookie.
            #[cfg(feature = "device")]
            if let Some(cookie) = device_cookie {
                response
                    .headers_mut()
                    .append(axum::http::header::SET_COOKIE, cookie);
                crate::session::layer::lifecycle::mark_cookie_response(response.headers_mut());
            }

            Ok(response)
        })
    }
}

/// The in-memory session state a request starts from, built from what the
/// load found. `rotation_fallback_used` is folded into `modified` so the
/// finalize path persists the re-signed fingerprint and re-issues the cookie
/// under the current key. A device found for a session that has no stored
/// row yet is carried in memory and persisted only when something else saves
/// the session, so a cookieless request stores nothing.
///
/// The registry entries the request knows of are those the loaded row stands
/// for: a signed-in row is registered under the key the request arrived
/// with. `registry` is the layer's own, when it has one.
fn seed_session_state<S>(
    load: crate::session::layer::lifecycle::LoadOutcome,
    (device_changed, registry): (bool, Option<Arc<dyn SessionRegistryHandle>>),
    pending_fingerprint: Option<String>,
    config: &SessionConfig,
    shared: Arc<HandleShared>,
    store: Arc<S>,
) -> SessionInner
where
    S: SessionStore + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    let row_stored = load.stored;
    // The state as loaded is the state the device resolver ran on.
    let device_resolved_for = load.data.auth_state.person_at_browser();
    let entries = load
        .loaded_row
        .as_ref()
        .map(|row| entries_left(row, *load.session.key()))
        .unwrap_or_default();
    let settled_by = match &registry {
        Some(_) => SettledBy::LayerRegistry,
        None => SettledBy::Finish,
    };
    SessionInner {
        session: load.session,
        data: load.data,
        device_resolved_for,
        missing_key_proof: load.missing_key_proof,
        modified: load.binding_invalidated
            || (device_changed && row_stored)
            || load.rotation_fallback_used
            || load.session_ended,
        needs_persist: false,
        regenerate: load.binding_invalidated,
        pre_cycle: None,
        pending_fingerprint,
        custom_limits: config.custom_limits(),
        custom_lost: false,
        shared,
        consume: Some(ConsumeTarget {
            store,
            ttl: config.ttl,
            loaded: load.loaded_row,
        }),
        entries: EntryLedger::of(entries, registry),
        settled_by,
        owed_ending: None,
        unverified: load.unverified,
        sign_in: SignIn::None,
        login_claim: None,
        arrived: Arrived::Carried,
    }
}

/// What [`resolve_device`] hands back.
#[cfg(feature = "device")]
struct ResolvedDevice {
    load: crate::session::layer::lifecycle::LoadOutcome,
    /// The resolved id differs from the loaded one.
    changed: bool,
    request: Request<Body>,
    /// The `Set-Cookie` of a device token this request was issued.
    cookie: Option<axum::http::HeaderValue>,
}

/// [`finish_in_task`] for a request whose handler answered `response`: when
/// the handler required the session to be stored and the finish did not
/// store it as the request left it, a 500 takes the response's place, or a
/// 503 where the request's session could not be checked
/// ([`SessionHandle::lost_required_write`]).
async fn finish_answering<S, B>(
    finish: Finish<S>,
    handle: &SessionHandle,
    response: &mut Response<B>,
) -> (FinalizeOutcome, bool)
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
    B: Default,
{
    let settled = finish_in_task(finish, handle).await;
    if let Some(refused) = handle.lost_required_write() {
        *response = refused;
    }
    settled
}

/// Run the owed [`Finish`] in a task of its own, in the request's tracing
/// span, so that dropping the caller cannot cut it short. A task that panicked (in a store or a sink the
/// application supplies) is logged at `error` and settles as one the
/// shutdown of the runtime cancelled: nothing is known to be stored, so no
/// cookie is set.
async fn finish_in_task<S>(finish: Finish<S>, handle: &SessionHandle) -> (FinalizeOutcome, bool)
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    // Boxed: the runtime moves a future it is handed several times on the way
    // into its task, and this one is moved by its address.
    let task = tokio::spawn(Box::pin(finish.run()).in_current_span());
    match join_step(task, "finishing a request's session").await {
        Some(settled) => settled,
        None => {
            // Nothing was settled, so no cookie is set for a session that
            // may not be stored, and a mark the task left before it panicked
            // does not stand.
            handle.note_ended();
            let session = handle.0.read().await.session;
            (
                FinalizeOutcome {
                    session,
                    session_changed: false,
                    rotation: None,
                    row: RowFate::Kept,
                },
                false,
            )
        }
    }
}

/// Everything that must still run after the handler of a request: the
/// session's write to the store and the move of its registry entry.
struct Finish<S> {
    store: S,
    config: Arc<SessionConfig>,
    metrics: Option<crate::metrics::MetricSinks>,
    clock: Arc<dyn axess_clock::Clock>,
    shared: Arc<HandleShared>,
    unknown_liveness: crate::session::layer::UnknownLiveness,
    /// Told of a session the finish ends (a rotation the registry cannot
    /// track, or one the store cannot make) before its row is removed.
    audit: Arc<dyn crate::session::layer::SessionEndAudit>,
    handle: SessionHandle,
    /// The request ran under a stored session the load trusted.
    stored: bool,
    /// The key gate, when device keys are enforced.
    #[cfg(feature = "device-keys")]
    key_binding: Option<Arc<device_keys::KeyGate>>,
}

impl<S> Finish<S>
where
    S: SessionStore + Clone + Send + Sync + 'static,
    S::Error: Send + Sync + 'static,
{
    async fn run(self) -> (FinalizeOutcome, bool) {
        // Before anything is done for the person signed in: a login that was
        // given up is nobody's.
        let given_up = self.handle.0.write().await.settle_given_up();
        record_ending(&*self.audit, given_up.sign_in.as_ref()).await;
        // A fresh session on a request that proved its device by key is
        // bound to the key, in the write that follows. The binding this
        // request made, here or at the registration path, is noted before
        // the write, and its row waits for the write to land.
        // Nothing of a session that could not be checked is stored, so no
        // key is bound to it.
        #[cfg(feature = "device-keys")]
        let unverified = self.handle.is_unverified().await;
        #[cfg(feature = "device-keys")]
        let added = match &self.key_binding {
            Some(gate) if !unverified => {
                device_keys::bind_after_handler(gate, &self.handle).await;
                device_keys::added_binding(&self.handle).await
            }
            _ => None,
        };
        let outcome = finalize_session(
            &self.store,
            &self.config,
            Reporting {
                metrics: self.metrics.as_ref(),
                audit: &*self.audit,
            },
            &*self.clock,
            &self.handle,
            self.stored,
            &*self.shared.rng,
        )
        .await;
        if matches!(outcome.row, RowFate::Stands(_) | RowFate::Retired) {
            record_ending(&*self.audit, given_up.before.as_ref()).await;
        }
        #[cfg(feature = "device-keys")]
        if let (Some(gate), Some(added)) = (&self.key_binding, added) {
            device_keys::record_binding(gate, &self.handle, &outcome, added).await;
        }
        let registry = self.handle.0.read().await.entries.registry();
        let settled = settle_registry(
            &self.store,
            registry.as_ref(),
            (self.unknown_liveness, &*self.audit),
            (self.clock.now(), self.config.ttl),
            &outcome,
        )
        .await;
        if settled != Settled::Stands {
            self.handle.note_ended();
        }
        // The entries that name no session go, as a last step that cannot undo
        // what was written.
        let fate = if settled.keeps_cookie() {
            outcome.row
        } else {
            RowFate::Retired
        };
        let released = {
            let guard = self.handle.0.read().await;
            guard.entries.settle(fate, &guard.data)
        };
        let ended = release_entries(registry.as_deref(), &released).await;
        let guard = self.handle.0.read().await;
        let what = (&guard.entries, outcome.row, ended);
        end_signed_out_rows(&self.store, what, (self.clock.now(), self.config.ttl)).await;
        drop(guard);
        let left = self.handle.0.write().await.entries.take_after_finish();
        if let Some(left) = left {
            left().await;
        }
        (outcome, settled.keeps_cookie())
    }
}

/// Resolve the device for a request and stamp it on the loaded session.
///
/// `Err(_)` from the resolver is logged by the erasure wrapper and leaves a
/// signed-in session's device as it was; with nobody signed in, it and an
/// absent resolver clear it (see `forget_device_held_for_nobody`).
/// `axum::body::Body` is `!Sync`, so `&Request<Body>` cannot be
/// borrowed across an `await`: the request is split into `(Parts, Body)`, the
/// resolver runs against the context built from the parts and the loaded
/// session, and the request is reassembled. Reports whether the resolved id
/// differs from the loaded one, so an unchanged device on a stable session
/// does not trigger a save on every request.
#[cfg(feature = "device")]
async fn resolve_device(
    mut load: crate::session::layer::lifecycle::LoadOutcome,
    req: Request<Body>,
    resolver: Option<Arc<dyn ErasedDeviceResolver>>,
) -> ResolvedDevice {
    let Some(resolver) = resolver else {
        return ResolvedDevice {
            changed: forget_device_held_for_nobody(&mut load.data),
            load,
            request: req,
            cookie: None,
        };
    };
    let (parts, body) = req.into_parts();
    let mut cx = ResolveContext::read(&parts);
    // Hand the resolver the person at the browser, so a device is matched
    // to its owner: the signed-in user, and under impersonation the
    // administrator, whose browser it is. A session in a step-up is still
    // that signed-in session and supplies the same, so its device, and a
    // bound key's proof of it, carry through the step. A guest, or a
    // session part-way through a login, supplies none: its claimed user is
    // not verified. Beside the person go the tenant the session runs in,
    // the device it was last bound to, for a request that presents no
    // device token, and whether it is an impersonation, whose tenant is the
    // user's and not the administrator's.
    if let Some(owner) = load.data.auth_state.person_at_browser() {
        let impersonated = load
            .data
            .auth_state
            .signed_in()
            .is_some_and(|signed_in| signed_in.impersonator.is_some());
        cx = cx.signed_in(
            owner,
            load.data.auth_state.tenant_id().copied(),
            load.data.device_id,
            impersonated,
        );
    }
    let resolution = resolver.resolve_erased(&cx).await;
    let cookie = cx.take_device_cookie();
    // Whether the device was proven is this request's answer and is never
    // stored: only the device's id is, so a session that is recognised on
    // one request and proven on the next is not rewritten for it. A resolver
    // that failed said nothing about the device: a signed-in session keeps
    // the one it was bound to and is not rewritten for it, a session with
    // nobody signed in keeps none, and it stays unproven, as
    // every loaded row is until a resolver answers (the load clears what a
    // store kept).
    let changed = match resolution {
        DeviceResolution::Resolved(resolved) => {
            let id = resolved.map(|b| b.id());
            // A bound session whose key this request proved has its bound
            // device proven by that key, whether or not the request also
            // presented the device's token.
            let bound_key = load
                .data
                .key_binding_in_force()
                .copied()
                .filter(|binding| load.data.key_proven && id == Some(binding.device_id))
                .and_then(|binding| {
                    cx.keys()
                        .for_device(&binding.tenant_id, &binding.device_id)
                        .copied()
                });
            let device_proven = matches!(resolved, Some(crate::device::BoundDevice::Proven(_)))
                || bound_key.is_some();
            // The proven key as the layer verified it, tenant included: a
            // resolver's word for a key the request's own check did not
            // prove is not taken.
            let device_key = match resolved {
                Some(crate::device::BoundDevice::Proven(proven)) => match proven.proof() {
                    crate::device_key::DeviceProof::Key(thumbprint) => {
                        cx.keys().key_of(&proven.id(), &thumbprint)
                    }
                    crate::device_key::DeviceProof::Token => None,
                },
                _ => None,
            }
            .or(bound_key);
            load.set_device_proof(device_proven, device_key);
            let changed = id != load.data.device_id;
            if changed {
                load.data.device_id = id;
            }
            changed
        }
        DeviceResolution::Failed => forget_device_held_for_nobody(&mut load.data),
    };
    drop(cx);
    ResolvedDevice {
        load,
        changed,
        request: Request::from_parts(parts, body),
        cookie,
    }
}

/// On a request that resolved nothing, a device the loaded row names holds
/// only while somebody is signed in, for whom it was resolved. With nobody
/// at the browser it was stamped on an earlier request, for the user that
/// request's login named, and this request may complete another person's
/// login: it is cleared, never a hint. Says whether it cleared one.
#[cfg(feature = "device")]
fn forget_device_held_for_nobody(data: &mut crate::session::layer::held::HeldData) -> bool {
    let held = data.auth_state.person_at_browser().is_none() && data.device_id.is_some();
    if held {
        data.device_id = None;
    }
    held
}

mod finish_guard;
use finish_guard::FinishGuard;

#[cfg(test)]
mod tests;
