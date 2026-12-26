//! The order the registry lists a user's sessions in, which is the order the
//! session limit ends them in: by the time each was registered. A login that
//! was admitted first and registered last is the newest, in the form of the
//! registration a script takes and in the one single commands take.

use super::super::internal::{ENDED_AT_MEMBER, user_keys};
use super::super::registry_tests::connect;
use super::ValkeySessionRegistry;
use crate::Admission;
use crate::authn::ids::UserId;
use crate::session::id::{SessionId, SessionKey};
use crate::session::store::{CutOff, MoveOutcome, RegisterOutcome, SessionRegistry};
use crate::testing::valkey_sweep;
use axess_clock::testing::{MockClock, Shift};
use axess_clock::{Clock, SignedDuration};
use axess_rng::SystemRng;
use fred::prelude::*;
use std::sync::Arc;
use std::time::Duration;

/// Which form of the registration a server takes.
#[derive(Debug, Clone, Copy)]
enum Form {
    Script,
    Commands,
}

/// An admission `age` before the registration it is handed to.
fn admitted_ago(age: Duration) -> Admission {
    let at = MockClock::at_reference().now();
    let age = SignedDuration::try_from(age).expect("a short age");
    Admission::since(at, at.plus(age))
}

async fn register(
    registry: &ValkeySessionRegistry,
    user: &UserId,
    session: &SessionKey,
    form: Form,
    age: Duration,
) -> RegisterOutcome {
    match form {
        Form::Script => registry
            .register(user, session, admitted_ago(age))
            .await
            .expect("a registration"),
        Form::Commands => {
            let keys = user_keys(&registry.prefix, user).expect("one slot");
            let now_ms = registry.now_ms(&keys).await.expect("the time");
            let age_ms = i64::try_from(age.as_millis()).expect("a short age");
            registry
                .register_by_commands(
                    &keys,
                    &session.to_string(),
                    (now_ms, 0.0),
                    now_ms - age_ms,
                    false,
                )
                .await
                .expect("a registration")
        }
    }
}

/// Of two logins that crossed, the one registered last is listed last,
/// although it was admitted first: the session limit counts up to the login
/// it is asked for, so only then does the later of the two see both. An
/// ending between the admission and the registration still refuses it.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn sessions_are_listed_by_registration_and_not_by_admission() {
    for form in [Form::Script, Form::Commands] {
        let sweep = valkey_sweep::on_node("crossed");
        let clock = MockClock::at_reference();
        let registry = ValkeySessionRegistry::with_options(
            connect().await,
            sweep.prefix(),
            Duration::from_secs(60),
        )
        .await
        .expect("a registry")
        .with_clock(Arc::new(clock.clone()));
        let user = UserId::new(&SystemRng);
        let [first_in, last_in, refused] =
            [(); 3].map(|()| SessionKey::of(&SessionId::new(&SystemRng)));

        let outcome = register(&registry, &user, &first_in, form, Duration::ZERO).await;
        assert_eq!(outcome, RegisterOutcome::Registered, "{form:?}");
        clock.set(clock.now().plus(SignedDuration::milliseconds(1)));
        let outcome = register(&registry, &user, &last_in, form, Duration::from_secs(5)).await;
        assert_eq!(outcome, RegisterOutcome::Registered, "{form:?}");
        assert_eq!(
            registry.active_sessions(&user).await.expect("the listing"),
            [first_in, last_in],
            "{form:?}"
        );

        registry.invalidate_user(&user).await.expect("an ending");
        clock.set(clock.now().plus(SignedDuration::seconds(1)));
        let outcome = register(&registry, &user, &refused, form, Duration::from_secs(2)).await;
        assert_eq!(outcome, RegisterOutcome::EndedSince, "{form:?}");
    }
}

/// The place a session takes is that of its registration also within one
/// millisecond, and when the time it goes by was read before that of a
/// registration already written. Such a place outlives no ending: a session
/// of the millisecond of the ending is not valid after it.
#[tokio::test]
#[ignore = "requires a running Valkey (VALKEY_URL)"]
async fn sessions_of_one_millisecond_are_listed_in_the_order_they_were_registered() {
    let sweep = valkey_sweep::on_node("one_ms");
    let clock = MockClock::at_reference();
    let registry = ValkeySessionRegistry::with_options(
        connect().await,
        sweep.prefix(),
        Duration::from_secs(60),
    )
    .await
    .expect("a registry")
    .with_clock(Arc::new(clock.clone()));
    let user = UserId::new(&SystemRng);
    let later = clock.now();
    let sessions = [(); 8].map(|()| SessionKey::of(&SessionId::new(&SystemRng)));

    for (at, session) in sessions.iter().enumerate() {
        // The last one read the time a millisecond before the others.
        let early = i64::from(at + 1 == sessions.len());
        clock.set(later.minus(SignedDuration::milliseconds(early)));
        let outcome = register(&registry, &user, session, Form::Script, Duration::ZERO).await;
        assert_eq!(outcome, RegisterOutcome::Registered);
    }
    clock.set(later);
    assert_eq!(
        registry.active_sessions(&user).await.expect("the listing"),
        sessions
    );

    let keys = user_keys(sweep.prefix(), &user).expect("one slot");
    let ended = (later.unix_millis() as f64, ENDED_AT_MEMBER);
    let _: i64 = connect()
        .await
        .zadd(&keys.ended_at, None, None, false, false, ended)
        .await
        .expect("ZADD");
    let [.., newest] = sessions;
    let next = SessionKey::of(&SessionId::new(&SystemRng));
    assert!(!registry.is_valid(&user, &newest).await.expect("is_valid"));
    assert_eq!(
        registry
            .invalidate_other_sessions(&user, &newest)
            .await
            .expect("a cut-off"),
        CutOff::NotHeld
    );
    assert_eq!(
        registry
            .move_session(&user, &newest, &next)
            .await
            .expect("a move"),
        MoveOutcome::OldGone
    );
}
