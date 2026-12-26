//! The statements every order is held to.

use std::collections::BTreeSet;

use axess_core::session::SessionKey;

use crate::doubles::Shared;
use crate::ledger::{Ledger, Person, moved_to};
use crate::world::{Opening, World};

/// A statement that an order can break.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Statement {
    /// A browser that is signed in has exactly one row, one entry under its
    /// key, and one success row that no recorded ending answers.
    SignedIn,
    /// A browser that is not signed in has none of them.
    NotSignedIn,
    /// Every entry has a row, and every signed-in row an entry.
    RowsAndEntries,
    /// Whoever is signed in has an account.
    Account,
    /// A session of another device is still there, unless the limit took it
    /// for a login that stands, or a kick or a cut-off ended it.
    OtherDevice,
    /// A session that is not the browser's any more, since a request with a
    /// cookie that named no row began another, is whole all the same: one row
    /// with its entry and its success row, or nothing.
    LeftBehind,
}

/// What an order broke.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Broken {
    pub statement: Statement,
    pub how: String,
}

/// What the check gathers.
struct Findings(BTreeSet<Broken>);

impl Findings {
    fn add(&mut self, statement: Statement, how: impl Into<String>) {
        self.0.insert(Broken {
            statement,
            how: how.into(),
        });
    }
}

/// The entries of everybody.
async fn entries(shared: &Shared) -> BTreeSet<(Person, SessionKey)> {
    let mut entries = BTreeSet::new();
    for person in Person::ALL {
        let held = shared.held(&person.id()).await;
        entries.extend(held.into_iter().map(|key| (person, key)));
    }
    entries
}

fn rows(ledger: &Ledger) -> BTreeSet<(Person, SessionKey)> {
    let rows = ledger.rows.iter();
    rows.filter_map(|(key, row)| row.person.map(|person| (person, *key)))
        .collect()
}

/// Hold the finished world to every statement. Rows and entries are compared
/// as the last answer left them; the browser and the other device then ask
/// for one page each behind the live check, which says who is signed in.
pub async fn broken(world: &World<'_>, opening: &Opening) -> BTreeSet<Broken> {
    let mut findings = Findings(BTreeSet::new());
    let shared = &world.shared;
    let (_, lines) = world.lines();
    // The limit may end the other device's session for a login that stands:
    // when there is room for one, or when a stranger's login is a further
    // session of the user's.
    let made_room = opening.one_at_a_time() || !lines.is_empty();
    let held = entries(shared).await;
    {
        let ledger = shared.ledger();
        let ending = still_ending(&ledger, &held);
        let mut stored = rows(&ledger);
        stored.retain(|(_, key)| !ending.contains(key));
        for entry in held
            .difference(&stored)
            .filter(|(_, key)| !lapses(&ledger, key))
        {
            let who = entry.0.name();
            findings.add(
                Statement::RowsAndEntries,
                format!("an entry of {who}'s without a row"),
            );
        }
        let ended_on_purpose =
            |key: &SessionKey| ledger.asked.contains(key) || (made_room && ledger.made_room(*key));
        for row in stored.difference(&held) {
            if !ended_on_purpose(&row.1) {
                let who = row.0.name();
                let how = format!("a signed-in row of {who}'s without an entry");
                findings.add(Statement::RowsAndEntries, how);
            }
        }
        if !ledger.signed_up && stored.iter().any(|(who, _)| *who == Person::Carol) {
            findings.add(Statement::Account, "a signed-in row without an account");
        }
        if let Some((_, key)) = &opening.other
            && !held.contains(&(Person::Alice, *key))
            && !ended_on_purpose(key)
        {
            findings.add(
                Statement::OtherDevice,
                "the other device's session was ended",
            );
        }
    }
    let browser = signed_in(world, 0, world.cookie.as_ref()).await;
    let mut others = BTreeSet::new();
    if let Some((cookie, key)) = &opening.other {
        let device = signed_in(world, 1, Some(cookie)).await;
        others = shared.ledger().names_of(*key);
        let own = |key: &SessionKey| others.contains(key);
        one_holder(&mut findings, shared, "the other device", device, &own).await;
    }
    let mut aside = others.clone();
    for (_, keys) in lines {
        let keys: BTreeSet<SessionKey> = keys.difference(&others).copied().collect();
        let held = entries(shared).await;
        left_behind(&mut findings, &shared.ledger(), &held, &keys);
        aside.extend(keys);
    }
    let own = |key: &SessionKey| !aside.contains(key);
    one_holder(&mut findings, shared, "the browser", browser, &own).await;
    findings.0
}

/// Whether the entry under `key` is left to its lifetime: that of a row the
/// store lost by itself, since nothing tells a request that it was not moved,
/// and one the registry did not end when it was asked to. Neither lets anybody
/// through without a row.
fn lapses(ledger: &Ledger, key: &SessionKey) -> bool {
    let gone = ledger
        .rows
        .get(key)
        .is_none_or(|row| moved_to(&row.data).is_some());
    gone && (ledger.lost.contains(key) || ledger.kept.contains(key))
}

/// The sessions a request was ending when one of its calls failed, by the
/// keys of their rows. The registry holds none of them, so nobody is let
/// through, and the next request that presents one ends it:
///
/// - one whose ending the audit log did not take;
/// - one that carries the claim of an ending;
/// - one that a kick, a cut-off or a sign-out took, and for whose row the store
///   did not answer;
/// - one whose ending is recorded, by a request that asked the store to rotate
///   it, was not answered, and found the row gone while another request had not
///   moved the entry after it yet;
/// - one whose entry a sign-out took by a call the registry did not answer,
///   while another request had moved it: under a layer that asks the registry,
///   or when that other request was a login, which leaves no trace. A session
///   that was rotated under a layer that does not ask is found by its trace.
///
/// The last three go by every key the entry of the session may have had.
pub fn still_ending(
    ledger: &Ledger,
    held: &BTreeSet<(Person, SessionKey)>,
) -> BTreeSet<SessionKey> {
    let listed: BTreeSet<SessionKey> = held.iter().map(|(_, key)| *key).collect();
    ledger
        .rows
        .iter()
        .filter(|(key, row)| {
            let names = ledger.entry_names_of(**key);
            let any = |of: &BTreeSet<SessionKey>| !names.is_disjoint(of);
            let taken = any(&ledger.asked) || any(&ledger.signed_out);
            ledger.unrecorded.contains(*key)
                || row.data.ending.is_some()
                || (taken && any(&ledger.unanswered_rows))
                || (any(&ledger.ended) && any(&ledger.unrotated))
                || (ledger.signed_out_unanswered(**key)
                    && (ledger.layer_asks || ledger.names_of(**key).is_disjoint(&ledger.kept)))
        })
        .map(|(key, _)| *key)
        .filter(|key| !listed.contains(key))
        .collect()
}

/// Whether the session with the keys `names` ends without a record of its
/// ending: one a login took the place of, of which the login's own success row
/// tells; one a step-up ended that was refused, of which its refusal tells; one
/// whose row the store lost; one whose record the audit log did not take; and
/// one a login had put in the place of the session that a sign-out ended by a
/// call the registry did not answer, whose record names the session by the key
/// it had before.
fn untold(ledger: &Ledger, names: &BTreeSet<SessionKey>) -> bool {
    let renamed = |key: &SessionKey| {
        ledger.signed_out_unanswered(*key)
            && !ledger.entry_names_of(*key).is_disjoint(&ledger.ended)
    };
    [&ledger.replaced, &ledger.lost, &ledger.unrecorded]
        .into_iter()
        .any(|kind| !names.is_disjoint(kind))
        || names.iter().any(renamed)
}

/// Hold a line of sessions that is no longer the browser's, those under
/// `keys`, to its statement. Its rows and entries are compared with the rest.
/// The row of one that a kick or a cut-off took lapses: no browser has the
/// cookie that would end it, and the registry does not hold it. So does the row
/// of one the session limit took and whose ending a sign-out then recorded.
fn left_behind(
    findings: &mut Findings,
    ledger: &Ledger,
    held: &BTreeSet<(Person, SessionKey)>,
    keys: &BTreeSet<SessionKey>,
) {
    let ending = still_ending(ledger, held);
    let recorded = |key: &SessionKey| !ledger.names_of(*key).is_disjoint(&ledger.ended);
    let taken =
        |key: &SessionKey| ledger.asked.contains(key) || (ledger.made_room(*key) && recorded(key));
    let rows: Vec<SessionKey> = rows(ledger)
        .into_iter()
        .filter(|row| held.contains(row) || !taken(&row.1))
        .map(|(_, key)| key)
        .filter(|key| keys.contains(key) && !ending.contains(key))
        .collect();
    if rows.len() > 1 {
        let how = format!("{} signed-in rows are left behind", rows.len());
        findings.add(Statement::LeftBehind, how);
    }
    let open: Vec<BTreeSet<SessionKey>> = ledger
        .unanswered()
        .into_iter()
        .filter(|names| !names.is_disjoint(keys) && !untold(ledger, names))
        .filter(|names| names.is_disjoint(&ending))
        .collect();
    let answers = |names: &BTreeSet<SessionKey>| rows.iter().any(|key| names.contains(key));
    if open.iter().any(|names| !answers(names)) {
        let how = "a success row is open for a session left behind without a row";
        findings.add(Statement::LeftBehind, how);
    }
    if !rows
        .iter()
        .all(|key| open.iter().any(|names| names.contains(key)))
    {
        let how = "a session is left behind without an open success row";
        findings.add(Statement::LeftBehind, how);
    }
}

/// Who is signed in with `cookie`, and under which key. A session in a
/// step-up is still signed in while the registry holds it: the live check
/// lets it through nowhere, and ends it nowhere either.
async fn signed_in(
    world: &World<'_>,
    place: usize,
    cookie: Option<&String>,
) -> Option<(Person, SessionKey)> {
    let (key, live) = world.look(place, cookie).await;
    let (person, waits) = {
        let ledger = world.shared.ledger();
        let row = ledger.rows.get(&key)?;
        (row.person?, !row.data.auth_state.is_authenticated())
    };
    let held = waits && world.shared.held(&person.id()).await.contains(&key);
    (live || held).then_some((person, key))
}

/// Hold one holder of a cookie, whose sessions are those under the keys
/// `own` names, to the first two statements.
async fn one_holder(
    findings: &mut Findings,
    shared: &Shared,
    who: &str,
    signed_in: Option<(Person, SessionKey)>,
    own: &(dyn Fn(&SessionKey) -> bool + Sync),
) {
    let entries = entries(shared).await;
    let ledger = shared.ledger();
    let mine = |all: BTreeSet<(Person, SessionKey)>| -> BTreeSet<(Person, SessionKey)> {
        all.into_iter().filter(|(_, key)| own(key)).collect()
    };
    let (mut rows, mut entries) = (mine(rows(&ledger)), mine(entries));
    entries.retain(|(_, key)| !lapses(&ledger, key));
    // The row of a session whose entry was taken goes with the next request
    // that asks for it to be live. In a step-up that is the one that brings the
    // factor, which is refused.
    let mut doomed: BTreeSet<SessionKey> = rows
        .iter()
        .filter(|(_, key)| {
            let taken = ledger.asked.contains(key) || ledger.made_room(*key);
            taken && !ledger.rows[key].data.auth_state.is_authenticated()
        })
        .map(|(_, key)| *key)
        .collect();
    doomed.extend(still_ending(&ledger, &entries));
    rows.retain(|(_, key)| !doomed.contains(key));
    let unanswered: Vec<BTreeSet<SessionKey>> = ledger
        .unanswered()
        .into_iter()
        .filter(|names| names.iter().any(own) && names.is_disjoint(&doomed))
        .collect();
    let open: Vec<BTreeSet<SessionKey>> = unanswered
        .into_iter()
        .filter(|names| !untold(&ledger, names))
        .collect();
    let expected: BTreeSet<_> = signed_in.into_iter().collect();
    let (statement, standing) = match signed_in {
        Some((person, _)) => (
            Statement::SignedIn,
            format!("signed in as {}", person.name()),
        ),
        None => (Statement::NotSignedIn, "not signed in".to_owned()),
    };
    for (what, there) in [("row", &rows), ("entry", &entries)] {
        for (person, _) in there.difference(&expected) {
            let how = format!(
                "{who} is {standing}, and has another {what} of {}'s",
                person.name()
            );
            findings.add(statement, how);
        }
        if !expected.is_subset(there) {
            findings.add(
                statement,
                format!("{who} is {standing}, without a {what} of its own"),
            );
        }
    }
    let is_live =
        |names: &BTreeSet<SessionKey>| signed_in.is_some_and(|(_, key)| names.contains(&key));
    if signed_in.is_some() && !open.iter().any(is_live) {
        findings.add(
            statement,
            format!("{who} is {standing}, without an open success row"),
        );
    }
    if open.iter().any(|names| !is_live(names)) {
        findings.add(
            statement,
            format!("{who} is {standing}, and another success row is open"),
        );
    }
}
