//! What a thief, another host of the site and a clock that was wrong try
//! against a bound session.

use super::*;

/// `GET /whoami` with exactly these `Cookie` fields.
async fn whoami_with_cookie_fields(world: &World, fields: &[Vec<u8>]) -> String {
    let mut request = Request::get("/whoami").header(header::USER_AGENT, UA);
    for field in fields {
        request = request.header(
            header::COOKIE,
            axum::http::HeaderValue::from_bytes(field).expect("a field value a server accepts"),
        );
    }
    let response = world.send(request.body(Body::empty()).unwrap()).await;
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// Any host of the site may set a cookie with `Domain`, with a value outside
/// ASCII too, and a browser sends it in the field that carries the session
/// cookie and the proof cookie.
#[tokio::test]
async fn a_planted_cookie_of_another_name_hides_no_genuine_one() {
    let world = world(KeyBindingPolicy::Prefer);
    let client = world.bound_client(&key(), KeyProofShape::Browser).await;
    let genuine = client.cookie_header(None);
    let beside = |planted: &str| format!("{genuine}; {planted}").into_bytes();
    assert_eq!(
        whoami_with_cookie_fields(&world, &[beside("theme=dark")]).await,
        "user",
        "control: a planted cookie in ASCII changes nothing"
    );
    assert_eq!(
        whoami_with_cookie_fields(&world, &[beside("theme=caf\u{e9}")]).await,
        "user",
        "a planted cookie of another name pushed the genuine ones out"
    );
}

/// its own, as HTTP/2 allows, and is read.
#[tokio::test]
async fn a_planted_cookie_hides_no_proof_in_its_own_field() {
    let world = world(KeyBindingPolicy::Prefer);
    let client = world.bound_client(&key(), KeyProofShape::Browser).await;
    let session = client.cookie_header(Some(&[SESSION])).into_bytes();
    let (name, value) = client
        .cookies
        .iter()
        .find(|(name, _)| name.starts_with(PROOF))
        .unwrap();
    let with = |planted: &str| format!("{name}={value}; {planted}").into_bytes();
    assert_eq!(
        whoami_with_cookie_fields(&world, &[session.clone(), with("theme=dark")]).await,
        "user",
        "control"
    );
    assert_eq!(
        whoami_with_cookie_fields(&world, &[session, with("theme=caf\u{e9}")]).await,
        "user",
        "a planted cookie pushed the bound device's proof out"
    );
}

/// Nor does it keep the user from signing in: the session a sign-in is given
/// is read by the next request.
#[tokio::test]
async fn a_planted_cookie_undoes_no_sign_in() {
    let world = world(KeyBindingPolicy::Prefer);
    for (planted, seen) in [("theme=dark", "user"), ("theme=caf\u{e9}", "user")] {
        let mut client = Client::default();
        world.get(&mut client, "/sign-in", None).await;
        let header = format!("{}; {planted}", client.cookie_header(None));
        assert_eq!(
            whoami_with_cookie_fields(&world, &[header.into_bytes()]).await,
            seen,
            "with {planted} beside the session cookie"
        );
    }
}

/// A request proof by `key` over `GET path`.
fn signed(key: &SoftwareKey, path: &str, iat: i64, jti: &str) -> String {
    let url = format!("{ORIGIN}{path}");
    let target = ProofTarget {
        method: "GET",
        url: &url,
    };
    key.sign_request(target, iat, jti)
}

/// One app key registered for an account in each of two tenants of one
/// origin: a proof names no tenant, so one the app sent with its first
/// session opens nothing with the cookies of the second.
#[tokio::test]
async fn a_request_proof_is_accepted_once_across_tenants() {
    let world = world_with(KeyBindingPolicy::Prefer, true);
    let first = world.signing_app(&key()).await;

    let mut second = world.signed_in_at(Some("beta.example")).await;
    let offer = second.offer.clone().unwrap();
    let url = world.config.registration_url(ORIGIN);
    let jws = World::sign(&key(), KeyProofShape::App, &url, &offer, true);
    let registered = world
        .post(
            &mut second,
            world.config.registration_path(),
            &[("dpop", jws.as_str())],
        )
        .await;
    assert_eq!(registered.status(), StatusCode::OK);

    let now = world.clock.now().unix_seconds();
    let cookies: &[&str] = &[SESSION, DEVICE];
    // The app sends the proof with its first session, and it is accepted.
    let captured = signed(&key(), "/whoami", now, "once");
    assert_eq!(ask(&world, &first, cookies, &captured).await, "user");
    assert_eq!(ask(&world, &first, cookies, &captured).await, "guest");
    // Whoever copied the second session's cookies replays that very proof.
    assert_eq!(
        world.get(&mut second.clone(), "/whoami", None).await,
        "guest"
    );
    assert_eq!(
        ask(&world, &second, cookies, &captured).await,
        "guest",
        "a request proof the app already sent was accepted a second time"
    );
}

/// The server's clock ran a day ahead for a moment and was set right: a proof
/// cookie minted in that moment is worth nothing a day longer than another.
#[tokio::test]
async fn a_proof_cookie_minted_under_a_fast_clock_ends_with_the_clock_set_right() {
    let world = world(KeyBindingPolicy::Prefer);
    let mut client = world.bound_client(&key(), KeyProofShape::Browser).await;
    world.clock.advance_secs(86_400);
    // The challenge is a day old by that clock, so it takes two trips.
    let stale = client.challenge.clone().unwrap();
    let shape = KeyProofShape::Browser;
    world
        .refresh(&mut client, Some(&key()), shape, &stale)
        .await;
    let current = client.challenge.clone().unwrap();
    assert_eq!(
        world
            .refresh(&mut client, Some(&key()), shape, &current)
            .await,
        StatusCode::OK
    );
    world.clock.advance_secs(-86_400);
    let copied = client.clone();
    world.clock.advance_secs(world.proof_lifetime() + 1);
    assert_eq!(
        world.get(&mut copied.clone(), "/whoami", None).await,
        "guest",
        "a copied proof cookie is served past proof_ttl plus acceptance_grace"
    );
}

/// What an operator has to do after such a moment, as the chapter says it: a
/// copy of a cookie minted then comes good a day later, and with the session
/// ended it still proves the device to a guest, until the device is revoked.
#[tokio::test]
async fn ending_the_session_leaves_a_cookie_minted_under_a_fast_clock_its_device() {
    let world = world(KeyBindingPolicy::Prefer);
    let mut client = world.bound_client(&key(), KeyProofShape::Browser).await;
    world.clock.advance_secs(86_400);
    let shape = KeyProofShape::Browser;
    for status in [StatusCode::FORBIDDEN, StatusCode::OK] {
        let challenge = client.challenge.clone().unwrap();
        assert_eq!(
            world
                .refresh(&mut client, Some(&key()), shape, &challenge)
                .await,
            status
        );
    }
    world.clock.advance_secs(-86_400);
    let copied = client.clone();
    assert_eq!(world.get(&mut client, "/sign-out", None).await, "out");

    world.clock.advance_secs(86_400);
    assert_eq!(
        world.get(&mut copied.clone(), "/whoami", None).await,
        "guest"
    );
    assert_eq!(world.get(&mut copied.clone(), "/proven", None).await, "key");
    world
        .devices
        .set_trust_level(
            &tenant(),
            &device_of(&copied),
            DeviceTrustLevel::Revoked,
            world.clock.now(),
        )
        .await
        .unwrap();
    assert_ne!(world.get(&mut copied.clone(), "/proven", None).await, "key");
    let mut signing_in = copied.clone();
    assert_eq!(world.get(&mut signing_in, "/sign-in", None).await, "in");
    assert_eq!(world.get(&mut signing_in, "/bound", None).await, "unbound");
}

/// Nor is a challenge issued in that moment good for a day.
#[tokio::test]
async fn a_challenge_issued_under_a_fast_clock_ends_with_the_clock_set_right() {
    let world = world(KeyBindingPolicy::Prefer);
    let mut client = world.bound_client(&key(), KeyProofShape::Browser).await;
    world.clock.advance_secs(86_400);
    let stale = client.challenge.clone().unwrap();
    let shape = KeyProofShape::Browser;
    world
        .refresh(&mut client, Some(&key()), shape, &stale)
        .await;
    let issued = client.challenge.clone().unwrap();
    assert_ne!(issued, stale);
    world.clock.advance_secs(-86_400);
    world
        .clock
        .advance_secs(world.config.challenge_ttl().as_secs() as i64 + 1);
    assert_eq!(
        world
            .refresh(&mut client, Some(&key()), shape, &issued)
            .await,
        StatusCode::FORBIDDEN,
        "a proof over a challenge older than challenge_ttl was accepted"
    );
}

/// Nor does `Require` serve a session that signed in at that moment, and is
/// bound to no key, for a day.
#[tokio::test]
async fn require_ends_an_unbound_session_dated_ahead_of_the_clock() {
    let world = world(KeyBindingPolicy::Require);
    world.clock.advance_secs(86_400);
    let mut client = world.signed_in().await;
    world.clock.advance_secs(-86_400);
    world.clock.advance_secs(window_secs(&world) + 1);
    assert_eq!(
        world.get(&mut client, "/whoami", None).await,
        "guest",
        "an unbound session is served under Require after its window"
    );
}
