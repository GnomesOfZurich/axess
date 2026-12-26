use super::*;
use crate::session::id::SessionId;
use axess_clock::SignedDuration;
use axess_clock::testing::MockClock;
use axess_clock::testing::Shift;
use std::time::Duration;

fn keys() -> KeyCookieKeys {
    KeyCookieKeys::new(&[1; 32], None)
}

fn proven() -> ProvenKey {
    ProvenKey {
        tenant: crate::authn::ids::testing::tenant("t"),
        device: crate::authn::ids::testing::device("d"),
        thumbprint: KeyThumbprint::from_bytes([9; 32]),
    }
}

fn now() -> Timestamp {
    MockClock::reference_time()
}

fn grace() -> Duration {
    Duration::from_secs(30)
}

#[test]
fn a_minted_proof_reads_back_as_the_key_it_was_minted_for() {
    let value = mint_proof(
        &keys(),
        &proven(),
        axess_clock::Until::At(now().plus(SignedDuration::seconds(600))),
    );
    assert_eq!(read_proof(&keys(), &value, now(), grace()), Some(proven()));
    assert!(value.len() < MAX_PROOF_COOKIE_BYTES, "{}", value.len());
}

/// Accepted up to one second before its expiry plus the grace, refused at
/// that instant and after it.
#[test]
fn a_proof_ends_exactly_at_its_expiry_plus_the_grace() {
    let expires = now().plus(SignedDuration::seconds(600));
    let value = mint_proof(&keys(), &proven(), axess_clock::Until::At(expires));
    let end = expires.plus(SignedDuration::seconds(30));
    assert!(
        read_proof(
            &keys(),
            &value,
            end.minus(SignedDuration::seconds(1)),
            grace()
        )
        .is_some()
    );
    assert_eq!(read_proof(&keys(), &value, end, grace()), None);
    assert_eq!(
        read_proof(
            &keys(),
            &value,
            end.plus(SignedDuration::seconds(1)),
            grace()
        ),
        None
    );
    // With no grace the expiry itself is the end.
    let before = expires.minus(SignedDuration::seconds(1));
    assert!(read_proof(&keys(), &value, before, Duration::ZERO).is_some());
    assert_eq!(read_proof(&keys(), &value, expires, Duration::ZERO), None);
}

/// Every field is under the MAC: a value with any one of them changed is not
/// one this layer minted.
#[test]
fn changing_any_field_of_a_proof_makes_it_fail() {
    let value = mint_proof(
        &keys(),
        &proven(),
        axess_clock::Until::At(now().plus(SignedDuration::seconds(600))),
    );
    let parts: Vec<&str> = value.split('.').collect();
    assert_eq!(parts.len(), 6);
    let other_tenant = crate::authn::ids::testing::tenant("other").to_string();
    let other_device = crate::authn::ids::testing::device("other").to_string();
    let other_thumbprint = KeyThumbprint::from_bytes([8; 32]).to_text();
    let later = (now().plus(SignedDuration::seconds(6000)))
        .unix_seconds()
        .to_string();
    let replacements: [(usize, &str); 5] = [
        (0, "v2"),
        (1, &other_tenant),
        (2, &other_device),
        (3, &other_thumbprint),
        (4, &later),
    ];
    for (index, replacement) in replacements {
        let mut edited = parts.clone();
        edited[index] = replacement;
        assert_eq!(
            read_proof(&keys(), &edited.join("."), now(), grace()),
            None,
            "field {index}"
        );
    }
    let flipped = if parts[5].starts_with('A') { "B" } else { "A" };
    let tag = format!("{flipped}{}", &parts[5][1..]);
    let mut damaged = parts.clone();
    damaged[5] = &tag;
    assert_eq!(
        read_proof(&keys(), &damaged.join("."), now(), grace()),
        None
    );
}

#[test]
fn malformed_values_are_refused_without_a_panic() {
    let good = mint_proof(
        &keys(),
        &proven(),
        axess_clock::Until::At(now().plus(SignedDuration::seconds(600))),
    );
    let padded_expiry = {
        let parts: Vec<&str> = good.split('.').collect();
        format!(
            "{}.{}.{}.{}.0{}.{}",
            parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]
        )
    };
    for value in [
        String::new(),
        "v1".to_string(),
        "v1.a.b.c.1.d".to_string(),
        format!("{good}.extra"),
        padded_expiry,
        "x".repeat(MAX_PROOF_COOKIE_BYTES + 1),
        "v1.t.d.AAAA.99999999999999999999.AAAA".to_string(),
    ] {
        assert_eq!(read_proof(&keys(), &value, now(), grace()), None, "{value}");
    }
}

/// A proof minted under the previous signing key still reads during the
/// rotation, one under an unknown key never does, and a new one is minted
/// under the current key.
#[test]
fn a_rotation_reads_the_previous_keys_proofs() {
    let old = keys();
    let rotated = KeyCookieKeys::new(&[2; 32], Some(&[1; 32]));
    let unrelated = KeyCookieKeys::new(&[3; 32], None);
    let under_old = mint_proof(
        &old,
        &proven(),
        axess_clock::Until::At(now().plus(SignedDuration::seconds(600))),
    );
    assert_eq!(
        read_proof(&rotated, &under_old, now(), grace()),
        Some(proven())
    );
    assert_eq!(read_proof(&unrelated, &under_old, now(), grace()), None);
    let under_new = mint_proof(
        &rotated,
        &proven(),
        axess_clock::Until::At(now().plus(SignedDuration::seconds(600))),
    );
    assert_eq!(read_proof(&old, &under_new, now(), grace()), None);
    assert_eq!(
        read_proof(&rotated, &under_new, now(), grace()),
        Some(proven())
    );
}

/// A rotation that names the same key as current and previous still reads
/// the proofs minted under it.
#[test]
fn a_rotation_naming_one_key_twice_still_reads_its_proofs() {
    let twice = KeyCookieKeys::new(&[1; 32], Some(&[1; 32]));
    let once = KeyCookieKeys::new(&[1; 32], None);
    let value = mint_proof(
        &once,
        &proven(),
        axess_clock::Until::At(now().plus(SignedDuration::seconds(600))),
    );
    assert_eq!(read_proof(&twice, &value, now(), grace()), Some(proven()));
}

fn headers(cookie: &str) -> axum::http::HeaderMap {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        axum::http::HeaderValue::from_str(cookie).unwrap(),
    );
    headers
}

/// The name's suffix is a digest of the tenant and the device, so two ids
/// that share their leading digits (as time-ordered ids do) keep separate
/// cookies, and so does one device id under two tenants.
#[test]
fn the_cookie_name_gives_each_device_a_slot_of_its_own() {
    let base = "__Host-axess_device_proof";
    let tenant = proven().tenant;
    let first = DeviceId::try_new("018f0000-0000-7000-8000-000000000001").unwrap();
    let second = DeviceId::try_new("018f0000-0000-7000-8000-000000000002").unwrap();
    let name = proof_cookie_name(base, &tenant, &first);
    let suffix = name.strip_prefix("__Host-axess_device_proof_").unwrap();
    assert_eq!(suffix.len(), 16);
    assert!(suffix.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(!first.to_string().replace('-', "").starts_with(suffix));
    assert_ne!(name, proof_cookie_name(base, &tenant, &second));
    let other_tenant = crate::authn::ids::testing::tenant("other");
    assert_ne!(name, proof_cookie_name(base, &other_tenant, &first));
    assert_eq!(name, proof_cookie_name(base, &tenant, &first));
}

/// The request path finds a bound device's cookie by its digest, without
/// writing the name: the check holds for the name the layer sets and for
/// no other spelling of it.
#[test]
fn the_bound_devices_cookie_is_found_by_its_digest_alone() {
    let base = "__Host-axess_device_proof";
    let key = proven();
    let digest = proof_cookie_digest(&key.tenant, &key.device);
    let name = proof_cookie_name(base, &key.tenant, &key.device);
    // The name a cookie set before this reader existed carries: the ids as
    // their `Display` writes them.
    let written = Sha256::digest(format!("{}.{}", key.tenant, key.device));
    assert_eq!(
        name,
        format!("{base}_{}", axess_rng::hex::encode(&written[..8]))
    );
    assert!(is_proof_cookie_named(&name, base, &digest));
    let suffix = name.strip_prefix(base).unwrap();
    let other = crate::authn::ids::testing::device("other");
    for spelling in [
        format!("{base}{}", suffix.to_ascii_uppercase()),
        format!("{base}{}", &suffix[..suffix.len() - 1]),
        format!("{name}0"),
        format!("{base}x{}", &suffix[1..]),
        format!("other{suffix}"),
        proof_cookie_name(base, &key.tenant, &other),
    ] {
        assert_ne!(spelling, name);
        assert!(
            !is_proof_cookie_named(&spelling, base, &digest),
            "{spelling}"
        );
    }
}

/// No proof is minted for longer than the longest lifetime a configuration
/// takes, by a node whose clock is ahead of this one's by no more than the
/// allowance. One that expires later was minted under a clock that was wrong.
#[test]
fn a_proof_that_expires_later_than_any_is_minted_for_is_refused() {
    let longest = SignedDuration::try_from(DeviceKeyConfig::PROOF_TTL_RANGE.1).unwrap();
    for (over, held) in [(0, true), (5, true), (6, false)] {
        let expires = now().plus(longest).plus(SignedDuration::seconds(over));
        let value = mint_proof(&keys(), &proven(), axess_clock::Until::At(expires));
        assert_eq!(read_proof(&keys(), &value, now(), grace()).is_some(), held);
    }
}

/// Two devices registered in one profile each prove their own key; cookies
/// of other names are not read, and a forged one proves nothing.
#[test]
fn the_proofs_of_a_request_are_read_by_name_prefix() {
    let base = "__Host-axess_device_proof";
    let first = proven();
    let second = ProvenKey {
        device: crate::authn::ids::testing::device("second"),
        ..proven()
    };
    let expires = now().plus(SignedDuration::seconds(600));
    let cookie = format!(
        "sid=abc; {}={}; {base}x=ignored; {}={}; {base}_ffffffff=v1.forged",
        proof_cookie_name(base, &first.tenant, &first.device),
        mint_proof(&keys(), &first, axess_clock::Until::At(expires)),
        proof_cookie_name(base, &second.tenant, &second.device),
        mint_proof(&keys(), &second, axess_clock::Until::At(expires)),
    );
    assert_eq!(
        read_proofs(&keys(), &headers(&cookie), base, None, now(), grace()),
        vec![first, second]
    );
    assert!(read_proofs(&keys(), &headers("sid=abc"), base, None, now(), grace()).is_empty());
    // A genuine value under any other name, which another host of the site
    // could set, is not read, whether or not the session is bound.
    let genuine = mint_proof(&keys(), &first, axess_clock::Until::At(expires));
    for name in ["proof", "axess_device_proof_x", &format!("{base}x")] {
        for bound in [None, Some((&first.tenant, &first.device))] {
            let cookie = headers(&format!("{name}={genuine}"));
            assert_eq!(
                read_proofs(&keys(), &cookie, base, bound, now(), grace()),
                [],
                "{name}"
            );
        }
    }
}

/// A value in the shape of a proof cookie whose MAC is under another key:
/// it parses, and only its MAC check refuses it.
fn forged() -> String {
    let stranger = KeyCookieKeys::new(&[2; 32], None);
    let expires = now().plus(SignedDuration::seconds(600));
    mint_proof(&stranger, &proven(), axess_clock::Until::At(expires))
}

/// Values that are no proof cost no MAC check and count toward no bound:
/// however many sit before a genuine proof, it is read.
#[test]
fn junk_values_before_a_genuine_proof_do_not_hide_it() {
    let base = "proof";
    let expires = now().plus(SignedDuration::seconds(600));
    let genuine = mint_proof(&keys(), &proven(), axess_clock::Until::At(expires));
    let mut cookie = String::new();
    for index in 0..4 * MAX_PROOF_COOKIES {
        cookie.push_str(&format!("{base}_{index:08}=junk; "));
    }
    cookie.push_str(&format!("{base}_last={genuine}"));
    assert_eq!(
        read_proofs(&keys(), &headers(&cookie), base, None, now(), grace()),
        vec![proven()]
    );
}

/// A request cannot make the layer verify an unbounded number of MACs: of
/// values that parse, at most the bound are checked, so a genuine proof
/// past that many forgeries is not read, and one inside the bound is.
#[test]
fn at_most_the_bound_of_mac_checks_is_made() {
    let base = "proof";
    let expires = now().plus(SignedDuration::seconds(600));
    let genuine = mint_proof(&keys(), &proven(), axess_clock::Until::At(expires));
    let mut cookie = String::new();
    for index in 0..MAX_PROOF_COOKIES {
        cookie.push_str(&format!("{base}_{index:08}={}; ", forged()));
    }
    cookie.push_str(&format!("{base}_last={genuine}"));
    assert!(
        read_proofs(&keys(), &headers(&cookie), base, None, now(), grace()).is_empty(),
        "the genuine cookie sits past the bound"
    );

    // The last cookie inside the bound is read.
    let mut cookie = String::new();
    for index in 1..MAX_PROOF_COOKIES {
        cookie.push_str(&format!("{base}_{index:08}={}; ", forged()));
    }
    cookie.push_str(&format!("{base}_last={genuine}"));
    assert_eq!(
        read_proofs(&keys(), &headers(&cookie), base, None, now(), grace()),
        vec![proven()]
    );
}

/// The cookie named for the device a session is bound to is read before
/// any other, so forgeries another page set beside it, however many and in
/// whatever order, cannot push its proof past the bound.
#[test]
fn forgeries_before_the_bound_devices_proof_do_not_hide_it() {
    let base = "__Host-axess_device_proof";
    let expires = now().plus(SignedDuration::seconds(600));
    let genuine = mint_proof(&keys(), &proven(), axess_clock::Until::At(expires));
    let mut cookie = String::new();
    for index in 0..2 * MAX_PROOF_COOKIES {
        cookie.push_str(&format!("{base}_{index:016}={}; ", forged()));
    }
    let name = proof_cookie_name(base, &proven().tenant, &proven().device);
    cookie.push_str(&format!("{name}={genuine}"));
    let key = proven();
    let bound = (&key.tenant, &key.device);
    assert_eq!(
        read_proofs(
            &keys(),
            &headers(&cookie),
            base,
            Some(bound),
            now(),
            grace()
        ),
        vec![proven()]
    );
    // Read by name prefix alone, it sits past the bound.
    assert!(read_proofs(&keys(), &headers(&cookie), base, None, now(), grace()).is_empty());
}

#[test]
fn an_offer_holds_for_its_session_tenant_and_device_until_it_expires() {
    let rng = crate::testing::mock_random::MockRng::new(5);
    // The offer binds the session's key, as the layer hands it over.
    let session = SessionKey::of(&SessionId::new(&rng));
    let other_session = SessionKey::of(&SessionId::new(&rng));
    let (tenant, device) = (proven().tenant, proven().device);
    let expires = now().plus(SignedDuration::seconds(120));
    let offer = mint_offer(
        &keys(),
        &session,
        &tenant,
        &device,
        axess_clock::Until::At(expires),
    );

    let holds = |session: &SessionKey, tenant: &TenantId, device: &DeviceId, at| {
        offer_holds(&keys(), &offer, session, tenant, device, at)
    };
    assert!(holds(&session, &tenant, &device, now()));
    assert!(holds(
        &session,
        &tenant,
        &device,
        expires.minus(SignedDuration::seconds(1))
    ));
    assert!(!holds(&session, &tenant, &device, expires), "expired");
    assert!(!holds(&other_session, &tenant, &device, now()));
    let other_tenant = crate::authn::ids::testing::tenant("other");
    assert!(!holds(&session, &other_tenant, &device, now()));
    let other_device = crate::authn::ids::testing::device("other");
    assert!(!holds(&session, &tenant, &other_device, now()));
    let extended = format!("{offer}.x");
    for forged in ["", "v1", "v1.1.AAAA", "v2.1.AAAA", extended.as_str()] {
        assert!(!offer_holds(
            &keys(),
            forged,
            &session,
            &tenant,
            &device,
            now()
        ));
    }
    // An offer has another shape than a proof, so it reads as none.
    assert_eq!(read_proof(&keys(), &offer, now(), grace()), None);
}

/// The proof cookie and the offer are MAC'd under one key and told apart by
/// their domain labels alone: the same fields under the two labels give
/// different tags, and a tag made under one label does not hold under the
/// other.
#[test]
fn the_two_domains_do_not_verify_each_others_tags() {
    let fields: [&[u8]; 4] = [b"tenant", b"device", b"thumbprint", b"expires"];
    let as_proof = mac(&keys().current, PROOF_DOMAIN, &fields);
    let as_offer = mac(&keys().current, OFFER_DOMAIN, &fields);
    assert_ne!(as_proof, as_offer);
    assert!(mac_holds(&keys(), PROOF_DOMAIN, &fields, &as_proof));
    assert!(mac_holds(&keys(), OFFER_DOMAIN, &fields, &as_offer));
    assert!(!mac_holds(&keys(), OFFER_DOMAIN, &fields, &as_proof));
    assert!(!mac_holds(&keys(), PROOF_DOMAIN, &fields, &as_offer));
    // The field boundaries are under the MAC too: the same bytes split
    // elsewhere are another message.
    let shifted: [&[u8]; 4] = [b"tenantd", b"evice", b"thumbprint", b"expires"];
    assert_ne!(as_proof, mac(&keys().current, PROOF_DOMAIN, &shifted));
}

/// The proof cookie is read whatever cookies stand beside it, by the same
/// table as the session cookie: it has a reader of its own.
#[test]
fn a_proof_is_found_beside_any_cookie_a_browser_may_send() {
    let expires = now().plus(SignedDuration::seconds(600));
    let genuine = mint_proof(&keys(), &proven(), axess_clock::Until::At(expires));
    let mut lost = Vec::new();
    for sent in axess_testing::cookie_fields::beside(&format!("proof_1={genuine}")) {
        let mut headers = axum::http::HeaderMap::new();
        for field in &sent.fields {
            let field = axum::http::HeaderValue::from_bytes(field).expect("a field value");
            headers.append(axum::http::header::COOKIE, field);
        }
        if read_proofs(&keys(), &headers, "proof", None, now(), grace()) != [proven()] {
            lost.push(sent.name);
        }
    }
    assert!(lost.is_empty(), "the proof is lost beside: {lost:#?}");
}

/// A genuine proof counts only in a cookie of the configured name and an
/// underscore: the `__Host-` prefix of that name is the browser's word that
/// this host set the cookie, which a value under another name does not
/// have. That holds with and without a device the session is bound to.
#[test]
fn a_genuine_proof_under_another_cookie_name_is_not_read() {
    let base = "__Host-axess_device_proof";
    let key = proven();
    let expires = now().plus(SignedDuration::seconds(600));
    let genuine = mint_proof(&keys(), &key, axess_clock::Until::At(expires));
    let own = proof_cookie_name(base, &key.tenant, &key.device);
    let without_prefix = own.strip_prefix("__Host-").unwrap();
    for bound in [None, Some((&key.tenant, &key.device))] {
        for name in [
            "other",
            without_prefix,
            base,
            "__Host-axess_device_proofs_1",
        ] {
            let cookie = headers(&format!("{name}={genuine}"));
            assert!(
                read_proofs(&keys(), &cookie, base, bound, now(), grace()).is_empty(),
                "{name}"
            );
        }
        let cookie = headers(&format!("{own}={genuine}"));
        assert_eq!(
            read_proofs(&keys(), &cookie, base, bound, now(), grace()),
            vec![key]
        );
    }
}

/// A cookie of another name with bytes outside ASCII is skipped on its own:
/// the proof in the same `Cookie` field is read.
#[test]
fn a_non_ascii_cookie_does_not_hide_the_proof_beside_it() {
    let base = "proof";
    let expires = now().plus(SignedDuration::seconds(600));
    let genuine = mint_proof(&keys(), &proven(), axess_clock::Until::At(expires));
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::COOKIE,
        axum::http::HeaderValue::from_bytes(format!("theme=é; {base}_last={genuine}").as_bytes())
            .unwrap(),
    );
    assert_eq!(
        read_proofs(&keys(), &headers, base, None, now(), grace()),
        vec![proven()]
    );
}
