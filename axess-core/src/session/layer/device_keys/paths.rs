//! The two device-key paths, registration and refresh: what a request to
//! either is answered, and how the browser draft's and the app's headers
//! are read and written.

use super::*;
use crate::session::id::SessionKey;

// ── The two paths ────────────────────────────────────────────────────────────

/// The routes a key is registered and proven at: what a session assembly's
/// `device_keys(..)` mounts inside the session layer it applies, which
/// supplies everything they need.
pub(crate) fn routes<St>(registration_path: &str, refresh_path: &str) -> axum::Router<St>
where
    St: Clone + Send + Sync + 'static,
{
    axum::Router::new()
        .route(
            registration_path,
            axum::routing::post(|request: Request<Body>| async move {
                for_its_client_alone(register(request).await)
            }),
        )
        .route(
            refresh_path,
            axum::routing::post(|request: Request<Body>| async move {
                for_its_client_alone(refresh(request).await)
            }),
        )
}

/// Mark an answer of a key path, whatever it says, as one for the client that
/// asked: no cache keeps it, and no other origin may embed or read it. The
/// draft recommends the second for the refresh endpoint, whose timing says
/// whether a session exists.
fn for_its_client_alone(mut response: Response) -> Response {
    let headers = response.headers_mut();
    crate::session::layer::lifecycle::mark_cookie_response(headers);
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

/// A final refusal at the refresh path: not the challenge's status, which a
/// browser answers by sending the same refresh again.
fn refused() -> Response {
    StatusCode::from_u16(draft::REFRESH_REFUSED_STATUS)
        .unwrap_or(StatusCode::BAD_REQUEST)
        .into_response()
}

/// The proof a request carries and the front-end that sent it.
fn presented_proof(headers: &HeaderMap) -> Option<(&str, KeyProofShape)> {
    let read = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    read(draft::RESPONSE_HEADER)
        .and_then(draft::request_header_string)
        .map(|jws| (jws, KeyProofShape::Browser))
        .or_else(|| read(APP_PROOF_HEADER).map(|jws| (jws, KeyProofShape::App)))
}

fn identifier(tenant: &TenantId, device: &DeviceId) -> String {
    format!("{tenant}.{device}")
}

/// Why the browser says it sent a request without refreshing the
/// registration of this device first. A claim: any client can send it.
pub(super) fn refresh_skipped(
    headers: &HeaderMap,
    tenant: &TenantId,
    device: &DeviceId,
) -> Option<RefreshSkipped> {
    let identifier = identifier(tenant, device);
    headers
        .get_all(draft::SKIPPED_HEADER)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| draft::SkipReason::read(value, &identifier))
        .map(RefreshSkipped::from)
}

/// Add the challenge to a response in both front-ends' headers.
fn put_challenge(headers: &mut HeaderMap, challenge: &KeyChallenge, id: &str) {
    let text = challenge.to_text();
    let browser = draft::challenge_header_value(&text, id);
    if let Ok(value) = HeaderValue::from_str(&browser) {
        headers.insert(HeaderName::from_static(draft::CHALLENGE_HEADER), value);
    }
    if let Ok(value) = HeaderValue::from_str(&text) {
        headers.insert(HeaderName::from_static(APP_CHALLENGE_HEADER), value);
    }
}

impl KeyGate {
    /// The attributes the proof cookie is set with, as the registration's
    /// description states them.
    fn cookie_attributes(&self) -> String {
        let secure = if self.keys.config().secure() {
            "; Secure"
        } else {
            ""
        };
        format!("Path=/{secure}; HttpOnly; SameSite={}", self.same_site)
    }

    fn proof_cookie(
        &self,
        (tenant, device): (&TenantId, &DeviceId),
        value: String,
        max_age_secs: i64,
    ) -> Option<HeaderValue> {
        let config = self.keys.config();
        let name = key_cookie::proof_cookie_name(config.proof_cookie_name(), tenant, device);
        let mut cookie = Cookie::new(name, value);
        cookie.set_http_only(true);
        cookie.set_secure(config.secure());
        cookie.set_same_site(self.same_site);
        cookie.set_path("/");
        cookie.set_max_age(time::Duration::seconds(max_age_secs));
        HeaderValue::from_str(&cookie.to_string()).ok()
    }

    /// Put a fresh proof cookie for `proven` on a response.
    fn put_proof(&self, headers: &mut HeaderMap, proven: &ProvenKey, now: Timestamp) {
        let ttl = self.keys.config().proof_ttl();
        let expires = axess_clock::Until::after(now, ttl);
        let value = key_cookie::mint_proof(&self.cookie_keys, proven, expires);
        let max_age = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        if let Some(cookie) = self.proof_cookie((&proven.tenant, &proven.device), value, max_age) {
            headers.append(header::SET_COOKIE, cookie);
        }
    }

    /// The answer that ends a registration: the device is revoked, gone or
    /// has no key. The client's proof cookie is expired with it.
    fn ended(&self, tenant: &TenantId, device: &DeviceId) -> Response {
        let status = StatusCode::from_u16(draft::ENDED_STATUS).unwrap_or(StatusCode::OK);
        let mut response = (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            draft::ENDED_BODY,
        )
            .into_response();
        if let Some(cookie) = self.proof_cookie((tenant, device), String::new(), 0) {
            response.headers_mut().append(header::SET_COOKIE, cookie);
        }
        response
    }

    /// The answer that only hands out the challenge to sign.
    fn challenged(&self, challenge: &KeyChallenge, id: &str) -> Response {
        let status = StatusCode::from_u16(draft::CHALLENGE_STATUS).unwrap_or(StatusCode::FORBIDDEN);
        let mut response = status.into_response();
        put_challenge(response.headers_mut(), challenge, id);
        response
    }

    /// The body a registration is answered with.
    fn description(
        &self,
        id: &str,
        (tenant, device): (&TenantId, &DeviceId),
        origin: &str,
    ) -> serde_json::Value {
        use draft::session as s;
        let config = self.keys.config();
        let mut description = serde_json::json!({
            (s::IDENTIFIER): id,
            (s::REFRESH_URL): config.refresh_path(),
            (s::SCOPE): { (s::SCOPE_ORIGIN): origin, (s::SCOPE_INCLUDE_SITE): false },
            (s::CREDENTIALS): [{
                (s::CREDENTIAL_TYPE): s::CREDENTIAL_TYPE_COOKIE,
                (s::CREDENTIAL_NAME): key_cookie::proof_cookie_name(config.proof_cookie_name(), tenant, device),
                (s::CREDENTIAL_ATTRIBUTES): self.cookie_attributes(),
            }],
        });
        let initiators = config.refresh_initiators();
        if !initiators.is_empty() {
            description[s::ALLOWED_REFRESH_INITIATORS] = serde_json::json!(initiators);
        }
        description
    }
}

/// What a registration needs of its session.
struct Registrant {
    /// The key of the session the offer was made to.
    session: SessionKey,
    user: UserId,
    /// The administrator, for a session that is an impersonation: the
    /// browser, and so the device and its key, is theirs.
    admin: Option<UserId>,
    tenant: TenantId,
    device: DeviceId,
}

impl Registrant {
    /// Whose the device must be, or is claimed for.
    fn owner(&self) -> &UserId {
        self.admin.as_ref().unwrap_or(&self.user)
    }
}

/// The session's standing to register a key now: signed in (authenticated,
/// or in a step-up of that session), inside the registration window its
/// login opened, with a device.
async fn registrant(gate: &KeyGate, session: &AuthSession, now: Timestamp) -> Option<Registrant> {
    let inner = session.handle().0.read().await;
    let signed_in = inner.data.auth_state.signed_in()?;
    if !gate.in_window(*signed_in.signed_in_at, now) {
        return None;
    }
    Some(Registrant {
        session: *inner.session.key(),
        user: *signed_in.user_id,
        admin: signed_in.impersonator.map(|by| by.admin),
        tenant: *signed_in.tenant_id,
        device: inner.device_in_force()?,
    })
}

/// `POST` on the registration path: add the key a proof carries to the
/// session's device, and bind the session to it.
async fn register(request: Request<Body>) -> Response {
    // Without the gate the layer does not enforce keys (no key service, or
    // the policy is off), and without a session there is no layer at all:
    // the path is then not one this deployment answers.
    let (Some(gate), Some(session)) = (
        request.extensions().get::<Arc<KeyGate>>().cloned(),
        request.extensions().get::<SessionHandle>().cloned(),
    ) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let config = gate.keys.config();
    // A host this deployment does not serve has no registration path.
    let Some(origin) = config.origin_for(RequestHead::of(&request)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let (session, headers) = (AuthSession::from_handle(session), request.headers());
    // Whose the session is could not be asked: the registration is not
    // refused, and may be sent again.
    if session.is_unverified().await {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let now = gate.now();
    let (Some(who), Some((jws, shape))) = (
        registrant(&gate, &session, now).await,
        presented_proof(headers),
    ) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    // The offer is whatever the proof says it answers; it must be one this
    // layer made to this session for this device, and not expired.
    let offer = axess_factors::key_proof::parse_key_proof(jws, factor_shape(shape))
        .ok()
        .and_then(|parsed| parsed.challenge().map(str::to_owned));
    let Some(offer) = offer.filter(|offer| {
        key_cookie::offer_holds(
            &gate.cookie_keys,
            offer,
            &who.session,
            &who.tenant,
            &who.device,
            now,
        )
    }) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let url = config.registration_url(&origin);
    let registered = gate
        .keys
        .register(Registration {
            tenant: &who.tenant,
            device: &who.device,
            owner: who.owner(),
            proof: KeyProof {
                jws,
                shape,
                method: "POST",
                url: &url,
            },
            offer: &offer,
            now,
        })
        .await;
    let registered = match registered {
        Ok(registered) => registered,
        Err(DeviceKeyError::Store(e)) => {
            tracing::warn!(error = %e, "device key registration: the device store failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        // The row kept changing under the write: nothing is wrong with the
        // request, and it may be sent again.
        Err(DeviceKeyError::Contended) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        // A proof that does not stand, a second key, another user's device,
        // a device that is revoked or gone: no registration.
        Err(
            DeviceKeyError::Proof(_)
            | DeviceKeyError::Registered
            | DeviceKeyError::NotOwner
            | DeviceKeyError::Ended,
        ) => return StatusCode::FORBIDDEN.into_response(),
        // A registration answers an offer, never a challenge, adds a key
        // where there is none, and takes no request proof: it is refused in
        // none of these ways, and were one to come, nothing is registered.
        Err(
            DeviceKeyError::Keyless
            | DeviceKeyError::Stale { .. }
            | DeviceKeyError::Replayed
            | DeviceKeyError::TooManyProofs
            | DeviceKeyError::ReplayStore(_)
            | DeviceKeyError::RequestProofsOff,
        ) => return StatusCode::FORBIDDEN.into_response(),
    };
    bind_registrant(&session, &who, registered.thumbprint, now).await;

    let id = identifier(&who.tenant, &who.device);
    let mut response =
        axum::Json(gate.description(&id, (&who.tenant, &who.device), &origin)).into_response();
    let proven = ProvenKey {
        tenant: who.tenant,
        device: who.device,
        thumbprint: registered.thumbprint,
    };
    // An app where request proofs are taken signs every request and needs
    // no proof cookie; giving it one would hand it a bearer value it never
    // asked for. It gets one at the refresh path if it calls it.
    let signs_every_request = shape == KeyProofShape::App && gate.keys.takes_request_proofs();
    if !signs_every_request {
        gate.put_proof(response.headers_mut(), &proven, now);
    }
    put_challenge(response.headers_mut(), &registered.challenge, &id);
    response
}

/// Bind the session that registered a key to it, unless it is bound already.
/// The binding's `SessionKeyBound` row is written by the layer once the
/// response's write has stored it
/// ([`record_binding`](super::record_binding)).
///
/// `who` was read before the device row was written, and another holder of
/// the session's handle may have changed the session during that write. The
/// session is bound only if, under its lock, it is still signed in as the
/// same user in the same tenant, under the same impersonating administrator,
/// on the same device; otherwise it is left unbound and the device keeps
/// its key.
async fn bind_registrant(
    session: &AuthSession,
    who: &Registrant,
    thumbprint: KeyThumbprint,
    now: Timestamp,
) {
    let mut inner = session.handle().0.write().await;
    // A session that is bound stays bound to what it was bound to: the
    // registration added a key to its device and binds nothing anew.
    if inner.data.key_binding_in_force().is_some() {
        return;
    }
    let still = inner.data.auth_state.signed_in().is_some_and(|signed_in| {
        *signed_in.user_id == who.user
            && *signed_in.tenant_id == who.tenant
            && signed_in.impersonator.map(|by| by.admin) == who.admin
    }) && inner.device_in_force() == Some(who.device);
    if !still {
        tracing::debug!("the session changed while its key was registered; not binding");
        return;
    }
    inner.data.key_binding = Some(SessionKeyBinding {
        owner: *who.owner(),
        tenant_id: who.tenant,
        device_id: who.device,
        thumbprint,
        bound_at: now,
    });
    inner.modified = true;
}

fn factor_shape(shape: KeyProofShape) -> axess_factors::key_proof::KeyProofShape {
    match shape {
        KeyProofShape::Browser => axess_factors::key_proof::KeyProofShape::Browser,
        KeyProofShape::App => axess_factors::key_proof::KeyProofShape::App,
    }
}

/// The device a refresh names: `<tenant>.<device>` in the identifier header.
pub(crate) fn named_device(headers: &HeaderMap) -> Option<(TenantId, DeviceId)> {
    let value = headers.get(draft::SESSION_ID_HEADER)?.to_str().ok()?;
    let (tenant, device) = draft::request_header_string(value)?.split_once('.')?;
    Some((
        TenantId::try_new(tenant).ok()?,
        DeviceId::try_new(device).ok()?,
    ))
}

/// `POST` on the refresh path: answer a proof over the device's current
/// challenge with a fresh proof cookie, and anything else with the
/// challenge to sign. Needs no session: a signed-out client keeps its proof
/// fresh, so the request that signs its user in is already proven.
async fn refresh(request: Request<Body>) -> Response {
    let Some(gate) = request.extensions().get::<Arc<KeyGate>>().cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // A host this deployment does not serve has no refresh path.
    let Some(origin) = gate.keys.config().origin_for(RequestHead::of(&request)) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let headers = request.headers();
    let Some((tenant, device)) = named_device(headers) else {
        return refused();
    };
    let now = gate.now();
    let id = identifier(&tenant, &device);
    let url = gate.keys.config().refresh_url(&origin);
    let presented = presented_proof(headers);
    let browser = matches!(presented, Some((_, KeyProofShape::Browser)));
    let outcome = match presented {
        Some((jws, shape)) => {
            let proof = KeyProof {
                jws,
                shape,
                method: "POST",
                url: &url,
            };
            gate.keys.prove(&tenant, &device, proof, now).await
        }
        // No proof: hand out the challenge.
        None => gate
            .keys
            .challenge(&tenant, &device, now)
            .await
            .and_then(|(_, current)| {
                gate.keys.metrics().key_proof_challenged();
                Err(DeviceKeyError::Stale { current })
            }),
    };
    match outcome {
        Ok(proved) => {
            // A browser takes over what its description says now; an app
            // reads none.
            let mut response = match browser {
                true => {
                    axum::Json(gate.description(&id, (&tenant, &device), &origin)).into_response()
                }
                false => StatusCode::OK.into_response(),
            };
            let proven = ProvenKey {
                tenant,
                device,
                thumbprint: proved.thumbprint,
            };
            gate.put_proof(response.headers_mut(), &proven, now);
            put_challenge(response.headers_mut(), &proved.next_challenge, &id);
            response
        }
        Err(DeviceKeyError::Stale { current }) => gate.challenged(&current, &id),
        Err(DeviceKeyError::Ended | DeviceKeyError::Keyless) => gate.ended(&tenant, &device),
        Err(DeviceKeyError::Store(e)) => {
            tracing::warn!(error = %e, "device key refresh: the device store failed");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        Err(DeviceKeyError::Contended) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
        // A value that is no proof, a proof for another request, a
        // signature that is not the key's: final, and said with a status a
        // browser does not read as "sign again".
        Err(DeviceKeyError::Proof(_)) => refused(),
        // A refresh proves a key the device has, for whoever holds it, and
        // takes no request proof: it is refused in none of these ways, and
        // were one to come, the answer is as final.
        Err(
            DeviceKeyError::Registered
            | DeviceKeyError::NotOwner
            | DeviceKeyError::Replayed
            | DeviceKeyError::TooManyProofs
            | DeviceKeyError::ReplayStore(_)
            | DeviceKeyError::RequestProofsOff,
        ) => refused(),
    }
}

#[cfg(test)]
mod tests;
