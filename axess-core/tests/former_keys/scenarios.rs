//! Each scenario on a world the caller built: the memory tests and the live
//! Valkey test run the same ones.

use std::time::Duration;

use axess_clock::Clock;
use axess_core::authn::service::Actor;
use axess_core::federation::sid_map::SidKey;

use crate::world::{Browser, ISSUER, SUBJECT, World, alice};

/// The rotations a handler can make: a completed step-up, the service's
/// `rotate_session`, and a bare `regenerate`.
pub const ROTATIONS: [(&str, &str); 3] = [
    ("/step-up", "Authenticated"),
    ("/rotate", "rotated"),
    ("/regenerate", "regenerated"),
];

fn sid_key(sid: &str) -> SidKey {
    (ISSUER.to_owned(), sid.to_owned())
}

/// An OAuth login, a rotation by `path`, then a back-channel logout naming
/// the login's `sid` (`by_sid`) or its subject alone: the provider is told
/// the session ended, and it has. The ending is reported by the key the
/// login registered.
pub async fn backchannel_after(w: &World, (path, answer): (&str, &str), by_sid: bool) {
    let mut b = Browser::default();
    let registered = w.oauth_login(&mut b, "idp-1").await;
    assert_eq!(w.get(&mut b, path).await, answer, "{path}");
    let current = w.key(&mut b).await;
    assert_ne!(current, registered, "{path} rotated the key");
    assert_eq!(
        w.held().await,
        vec![current],
        "{path}: held under its new key"
    );

    let status = if by_sid {
        w.backchannel_logout(None, Some("idp-1")).await
    } else {
        w.backchannel_logout(Some(SUBJECT), None).await
    };

    assert_eq!(status, 200, "{path}, by sid {by_sid}");
    assert!(
        w.held().await.is_empty(),
        "{path}, by sid {by_sid}: the registry holds nothing for the session"
    );
    assert_eq!(
        w.reported.keys(),
        vec![registered],
        "{path}, by sid {by_sid}: reported once, by the key the login registered"
    );
    assert_eq!(w.unmatched(), 0, "{path}, by sid {by_sid}");
    assert_eq!(
        w.get(&mut b, "/whoami").await,
        "guest",
        "{path}, by sid {by_sid}: the next request with the cookie is a guest"
    );
}

/// An OAuth login that begins an impersonation, after a step-up when
/// `stepped_up`, then the provider's logout token for the login: the
/// impersonation it left behind ends.
pub async fn backchannel_during_an_impersonation(w: &World, by_sid: bool, stepped_up: bool) {
    let mut b = Browser::default();
    let registered = w.oauth_login(&mut b, "idp-1").await;
    if stepped_up {
        assert_eq!(w.get(&mut b, "/step-up").await, "Authenticated");
    }
    w.clock.advance_secs(1);
    assert_eq!(w.get(&mut b, "/impersonate").await, "impersonating");
    assert_eq!(w.get(&mut b, "/whoami").await, "user");
    // A rotation of the impersonated session leaves that as it is.
    assert_eq!(w.get(&mut b, "/rotate").await, "rotated");
    assert_eq!(w.get(&mut b, "/whoami").await, "user");

    let status = if by_sid {
        w.backchannel_logout(None, Some("idp-1")).await
    } else {
        w.backchannel_logout(Some(SUBJECT), None).await
    };

    let case = format!("by sid {by_sid}, stepped up {stepped_up}");
    assert_eq!(status, 200, "{case}");
    assert_eq!(w.get(&mut b, "/whoami").await, "guest", "{case}");
    assert!(w.held().await.is_empty(), "{case}");
    assert_eq!(w.reported.keys(), vec![registered], "{case}");
}

/// An OAuth login and a step-up, then the front-channel logout of the
/// login's `sid` from the session's own browser: the session ends.
pub async fn frontchannel_after_a_step_up(w: &World) {
    let mut b = Browser::default();
    let registered = w.oauth_login(&mut b, "idp-1").await;
    assert_eq!(w.get(&mut b, "/step-up").await, "Authenticated");
    assert_ne!(w.key(&mut b).await, registered);

    w.frontchannel_logout(&mut b, "idp-1").await;

    assert!(w.held().await.is_empty(), "the session is ended");
    assert!(
        w.sid.get(&sid_key("idp-1"), None).await.unwrap().is_some(),
        "the sid still names the session that ended"
    );
    assert_eq!(w.get(&mut b, "/whoami").await, "guest");
}

/// The same, sent from another session's browser: nothing is ended.
pub async fn frontchannel_from_another_session(w: &World) {
    let (mut mine, mut other) = (Browser::default(), Browser::default());
    w.oauth_login(&mut mine, "idp-1").await;
    w.oauth_login(&mut other, "idp-2").await;
    assert_eq!(w.get(&mut mine, "/step-up").await, "Authenticated");
    let current = w.key(&mut mine).await;

    w.frontchannel_logout(&mut other, "idp-1").await;

    assert!(
        w.held().await.contains(&current),
        "another session's request ends nothing"
    );
    assert!(
        w.sid.get(&sid_key("idp-1"), None).await.unwrap().is_some(),
        "the mapping stays"
    );
    assert_eq!(w.get(&mut mine, "/whoami").await, "user");
    assert_eq!(w.get(&mut other, "/whoami").await, "user");
}

/// An OAuth login with no `sid`, which only the subject records reach, and
/// a rotation; then another login, whose upkeep sweeps the subject records:
/// the rotated session's record stays, so a logout by `sub` still ends it.
pub async fn the_sweep_keeps_a_rotated_session(w: &World) {
    let (mut b, mut later) = (Browser::default(), Browser::default());
    let registered = w.oauth_login(&mut b, "-").await;
    assert_eq!(w.get(&mut b, "/step-up").await, "Authenticated");
    let later_key = w.oauth_login(&mut later, "-").await;

    let subjects = w.sid.subject_sessions(ISSUER, SUBJECT, None).await.unwrap();
    assert!(
        subjects.iter().any(|held| held.session == registered),
        "the sweep kept the rotated session's record: {subjects:?}"
    );

    assert_eq!(w.backchannel_logout(Some(SUBJECT), None).await, 200);
    assert_eq!(w.get(&mut b, "/whoami").await, "guest");
    let mut reported = w.reported.keys();
    reported.sort();
    let mut expected = vec![registered, later_key];
    expected.sort();
    assert_eq!(reported, expected, "both sessions of the subject ended");
}

/// An OAuth login with no `sid` whose session is ended by a kick, then
/// another login: its upkeep's sweep forgets the ended session's subject
/// record.
pub async fn the_sweep_forgets_an_ended_session(w: &World) {
    let (mut b, mut later) = (Browser::default(), Browser::default());
    let registered = w.oauth_login(&mut b, "-").await;
    w.authn
        .invalidate_session(&alice(), &registered, Actor::System)
        .await
        .expect("the kick");
    let later_key = w.oauth_login(&mut later, "-").await;

    let listed = w.sid.subject_sessions(ISSUER, SUBJECT, None).await.unwrap();
    let left: Vec<_> = listed
        .iter()
        .map(|held| (held.user, held.session))
        .collect();
    assert_eq!(
        left,
        vec![(alice(), later_key)],
        "only the live session's record is left"
    );
}

/// `active_sessions` is read, the session rotates, and the listed key is
/// kicked: the session ends, its row goes, and the audit row names the key
/// it was under when it ended.
pub async fn a_kick_after_a_rotation(w: &World) {
    let mut b = Browser::default();
    w.oauth_login(&mut b, "idp-1").await;
    let listed = w.authn.active_sessions(&alice()).await.expect("listed");
    assert_eq!(w.get(&mut b, "/step-up").await, "Authenticated");
    let current = w.key(&mut b).await;
    assert_ne!(vec![current], listed);
    let rows = w.invalidation_rows().len();

    w.authn
        .invalidate_session(&alice(), &listed[0], Actor::Admin(&crate::world::admin()))
        .await
        .expect("a kick of a listed key ends the session");

    assert!(w.held().await.is_empty(), "the session is ended");
    assert!(!w.row(&current).await, "its row is deleted");
    let after = w.invalidation_rows();
    assert_eq!(after.len(), rows + 1, "one row");
    assert_eq!(
        after.last(),
        Some(&Some(current)),
        "the row names the key the session was under when it ended"
    );
    assert_eq!(w.get(&mut b, "/whoami").await, "guest");
}

/// An OAuth login whose session a kick ended, and a back-channel logout
/// for it, by `sid` or by `sub`: nothing is reported, no row is written,
/// the records go, and the token counts as one that ended nothing.
pub async fn a_logout_for_a_session_that_is_gone(w: &World, by_sid: bool) {
    let mut b = Browser::default();
    let registered = w.oauth_login(&mut b, "idp-1").await;
    w.authn
        .invalidate_session(&alice(), &registered, Actor::System)
        .await
        .expect("the kick");
    let rows = w.invalidation_rows().len();

    let status = if by_sid {
        w.backchannel_logout(None, Some("idp-1")).await
    } else {
        w.backchannel_logout(Some(SUBJECT), None).await
    };

    assert_eq!(status, 200, "by sid {by_sid}");
    assert!(
        w.reported.keys().is_empty(),
        "by sid {by_sid}: no ending is reported"
    );
    assert_eq!(
        w.invalidation_rows().len(),
        rows,
        "by sid {by_sid}: no row is written"
    );
    // The `sid` keeps naming the session that ended, so that another token
    // for it is not taken for one about the subject.
    let mapping = w.sid.get(&sid_key("idp-1"), None).await.unwrap();
    assert!(mapping.is_some(), "by sid {by_sid}: the mapping stays");
    if !by_sid {
        assert!(
            w.sid
                .subject_sessions(ISSUER, SUBJECT, None)
                .await
                .unwrap()
                .is_empty(),
            "the subject record is removed"
        );
    }
    assert_eq!(w.unmatched(), 1, "by sid {by_sid}: counted as unmatched");
}

/// Two OAuth logins, one that a kick ended before a back-channel logout for
/// the subject alone, one that the logout ends. A login after it stands when
/// tokens for the earlier `sid`s arrive, late or sent again, with the subject
/// beside them: each `sid` names a session that ended, not the subject.
pub async fn a_late_token_for_a_sid_a_logout_by_subject_ended(w: &World) {
    let (mut kicked, mut ended, mut later) =
        (Browser::default(), Browser::default(), Browser::default());
    let first = w.oauth_login(&mut kicked, "idp-1").await;
    w.oauth_login(&mut ended, "idp-2").await;
    w.authn
        .invalidate_session(&alice(), &first, Actor::System)
        .await
        .expect("the kick");
    assert_eq!(w.backchannel_logout(Some(SUBJECT), None).await, 200);
    assert_eq!(w.get(&mut ended, "/whoami").await, "guest");
    let reported = w.reported.keys().len();

    let current = w.oauth_login(&mut later, "idp-3").await;
    for sid in ["idp-1", "idp-2"] {
        assert_eq!(w.backchannel_logout(Some(SUBJECT), Some(sid)).await, 200);
        assert_eq!(w.held().await, vec![current], "{sid}: the later login");
        assert_eq!(w.get(&mut later, "/whoami").await, "user", "{sid}");
    }
    assert_eq!(w.reported.keys().len(), reported, "nothing more ended");
}

/// The same two days after the first login: its session lapsed unused, and
/// the logins since have asked the session registry for it. A late token for
/// its `sid` still names a session that is gone.
pub async fn a_late_token_for_a_session_that_lapsed(w: &World) {
    let (mut lapsed, mut other, mut later) =
        (Browser::default(), Browser::default(), Browser::default());
    w.oauth_login(&mut lapsed, "idp-1").await;
    w.clock.advance_secs(2 * 24 * 3600);
    w.oauth_login(&mut other, "idp-2").await;
    let current = w.oauth_login(&mut later, "idp-3").await;

    let status = w.backchannel_logout(Some(SUBJECT), Some("idp-1")).await;

    assert_eq!(status, 200);
    assert!(w.held().await.contains(&current), "the later login stands");
    assert_eq!(w.get(&mut other, "/whoami").await, "user");
    assert_eq!(w.get(&mut later, "/whoami").await, "user");
}

/// The `sid` the provider names in both logins of
/// [`a_request_beside_a_login_again`], `-` for none, and whether the session
/// is rotated between the two.
pub const RELOGINS: [(&str, bool); 3] =
    [("-", false), ("idp-session", false), ("idp-session", true)];

/// The user logs in again, and another tab asks something before the
/// response is out: it is served, the login stands under one entry, and the
/// sid store is left with no end owed.
pub async fn a_request_beside_a_login_again(w: &World, sid: &str, rotated: bool) {
    let mut here = Browser::default();
    w.oauth_login(&mut here, sid).await;
    if rotated {
        assert_eq!(w.get(&mut here, "/rotate").await, "rotated");
    }
    let mut tab = here.clone();
    let again = format!("/held-oauth/{sid}");
    let (answer, seen) = tokio::join!(w.get(&mut here, &again), async {
        w.gate.until_entered().await;
        let seen = w.get(&mut tab, "/whoami").await;
        // An end that waits for the response is one a shutdown waits for.
        if sid != "-" {
            assert_eq!(w.authn.drain_owed_ends(Duration::ZERO).await, 1);
        }
        w.gate.open();
        seen
    });
    assert_eq!(w.authn.drain_owed_ends(Duration::ZERO).await, 0);
    let case = format!("{sid}, rotated: {rotated}");
    assert_eq!((answer.as_str(), seen.as_str()), ("in", "user"), "{case}");
    assert_eq!(w.get(&mut here, "/whoami").await, "user", "{case}");
    assert_eq!(w.held().await, [w.key(&mut here).await], "{case}");
    let later = w
        .clock
        .now()
        .checked_add(axess_clock::SignedDuration::hours(1))
        .expect("a time");
    let owed = w.sid.owed_ends_before(later, 9).await;
    assert!(owed.expect("the sid store").is_empty(), "{case}");
}
