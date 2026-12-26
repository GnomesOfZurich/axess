//! Valkey implementations of [`SidStore`] and [`LogoutReplayLog`], so
//! back-channel logout works across instances.
//!
//! Every operation is one Lua script, so a mapping, its session record and
//! its indexes change together. Scripts address keys beyond the ones they
//! are passed (the subject and session records they read out of a record),
//! so on a cluster every key of the store must hash to one slot. The store
//! puts its whole prefix in a hash tag, so its keys share one slot on any
//! cluster with no setting of the operator's; a prefix that is empty or
//! begins with `}` would split them and is refused when the store is built
//! ([`ValkeySidStore::with_prefix`]). The replay log's keys
//! are single: each of its scripts takes one key.
//!
//! # Keys
//!
//! `<prefix>` is the store's prefix (default `axess:logout`); the braces
//! around it are literal characters, the hash tag. `<key>` is the session's
//! [`SessionKey`], 64 hexadecimal characters.
//!
//! - `{<prefix>}:v2:sid:<issuer>:<sid>`: the mapping, one JSON record that
//!   names its session by the key, expiring after the `sid` time to live, and
//!   under the same name with `:displaced` the record it took the place of,
//!   for ten minutes.
//! - `{<prefix>}:v2:sub:<issuer>:<subject>`: a hash from session key to
//!   `{user, tenant, sid}`, the subject registry. A registration drops entries
//!   whose session record has expired.
//! - `{<prefix>}:v2:ses:<key>`: the session's subject record, and
//!   `{<prefix>}:v2:ses:<key>:sids`: the set of mapping keys that name it.
//! - `{<prefix>}:v2:owed`: the sessions owed an end, a sorted set of keys
//!   scored by the microsecond each became owed, and `{<prefix>}:v2:owed:who`:
//!   a hash from session key to the issuer and user to end it under. Both
//!   expire after the subject time to live, renewed by every write.
//! - `{<prefix>}:v2:out:<digest>`: when a logout token was last received
//!   that named one `sid` or subject, in microseconds, for an hour. The
//!   digest is of the issuer, the tenant and the name.
//! - `<prefix>:jti:<issuer>:<jti>`: one replay-log pair, under the replay
//!   log's own prefix.
//!
//! Strings that come from a token are length-prefixed in a key, so two
//! different pairs never share one. No key, field or value of the store
//! holds a session id. Records an earlier release wrote under
//! `<prefix>:sid:`, `<prefix>:sub:` and `<prefix>:ses:` named sessions by
//! their ids; they are never read, and expire by their time to live.

use std::time::Duration;

use axess_clock::Timestamp;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use fred::prelude::*;
use serde::{Deserialize, Serialize};

use super::logout_note::{self, NoteKey};
use super::replay_log::{LogoutReplayLog, Recorded, ReplayFuture, ReplayLogError};
use super::sid_map::{DisplacedSid, RestoreOutcome, SidEntry, SidKey, SidLookup, SubjectSession};
use super::sid_store::{SidFuture, SidStore, SidStoreError};
use crate::authn::ids::{TenantId, UserId};
use crate::session::id::SessionKey;
use crate::valkey_once::{ANSWER_KEPT_SECS, call_mark};
use axess_factors::oidc::logout_token::JTI_RETENTION;
use axess_rng::SystemRng;

pub use super::sid_map::DEFAULT_SID_TTL;

/// Default time to live of a subject record: thirty days. A session that
/// outlives it is no longer found by a `sub` logout.
pub const DEFAULT_SUBJECT_TTL: Duration = Duration::from_secs(30 * 24 * 3600);

/// How long a pair stays in flight if its instance dies before settling it.
const IN_FLIGHT_SECS: u64 = 120;

const DEFAULT_PREFIX: &str = "axess:logout";

/// A key prefix [`ValkeySidStore::with_prefix`] refuses: one that is empty or
/// begins with a closing brace. The store puts its prefix in a hash tag, and
/// such a prefix would leave the tag empty, so the store's keys would lie in
/// different cluster slots and its scripts would fail on a cluster.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the sid store's key prefix {prefix:?} is empty or begins with a closing brace: \
     its keys would lie in different cluster slots"
)]
pub struct SidPrefixError {
    /// The prefix refused.
    pub prefix: String,
}

mod scripts;
use scripts::{
    FORGET, INSERT, NOTE, NOTED, OWED_BEFORE, RECORD_JTI, REGISTER, REMOVE_IF, REMOVE_SESSION,
    RESTORE, SETTLE_OWED,
};

/// One `sid` mapping as stored.
#[derive(Serialize, Deserialize)]
struct SidRecord {
    /// IdP subject.
    sub: String,
    /// Tenant, when the login was recorded for one.
    t: Option<String>,
    /// Local user.
    u: String,
    /// The local session's key, 64 hexadecimal characters.
    s: String,
    /// Insertion time, microseconds since the epoch.
    at: i64,
}

/// One session's subject record as stored.
#[derive(Serialize)]
struct SessionRecord<'a> {
    /// Issuer.
    i: &'a str,
    /// Local user.
    u: String,
    /// The subject hash this session is listed in.
    k: &'a str,
}

/// Whom a session owed an end is ended for, as stored.
#[derive(Deserialize)]
struct OwedRecord {
    /// Issuer of the mapping that was displaced.
    i: String,
    /// Local user.
    u: String,
}

/// One subject-registry value as stored.
#[derive(Serialize, Deserialize)]
struct SubjectValue {
    /// Local user.
    u: String,
    /// Tenant, when the login was recorded for one.
    t: Option<String>,
    /// The `sid` the login carried. 0.21.0 left it out.
    #[serde(default)]
    sid: Option<String>,
}

/// A part of a key that came from a token: length-prefixed, so two different
/// parts never run together.
fn part(s: &str) -> String {
    format!("{}:{s}", s.len())
}

/// The text every key of a [`ValkeySidStore`] begins with: `{<prefix>}:v2`.
///
/// Why this puts every key of the store in one cluster slot. A cluster hashes
/// a key by the text between its first `{` and the first `}` after that one,
/// when that text is not empty, and by the whole key otherwise. The first
/// `{` of every key built here is the one this function writes, at the
/// start. The first `}` after it is the first `}` inside the prefix when the
/// prefix holds one, and else the one this function writes after the prefix.
/// Either way the tag is the prefix up to its first `}`, a text that depends
/// on the prefix alone and is not empty unless the prefix is empty or begins
/// with `}`. What follows the stem (an issuer, a subject, a `sid` a provider
/// chose, braces included) cannot move either brace, so for every other
/// prefix all keys of the store share one slot, whatever the token held.
/// The two forms that would leave the tag empty are refused here, when the
/// store is built.
///
/// The `v2` part keeps the names of this release apart from those an
/// earlier release wrote, whose records named a session by its id: none of
/// those is ever read.
fn key_stem(prefix: &str) -> Result<String, SidPrefixError> {
    if prefix.is_empty() || prefix.starts_with('}') {
        return Err(SidPrefixError {
            prefix: prefix.to_string(),
        });
    }
    Ok(format!("{{{prefix}}}:v2"))
}

fn fail(e: impl std::fmt::Display) -> SidStoreError {
    SidStoreError(e.to_string())
}

fn secs(ttl: Duration) -> String {
    ttl.as_secs().max(1).to_string()
}

fn micros(at: Timestamp) -> i64 {
    at.unix_micros()
}

fn from_micros(at: i64) -> Timestamp {
    Timestamp::from_unix_micros(at).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// A [`SidStore`] on Valkey (or Redis). See the [module docs](self).
#[derive(Clone)]
pub struct ValkeySidStore {
    client: Client,
    /// `{<prefix>}:v2`, which every key of the store begins with.
    stem: String,
    sid_ttl: Duration,
    subject_ttl: Duration,
}

impl ValkeySidStore {
    /// A store on `client`, which the caller built and `init()`ed.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            stem: format!("{{{DEFAULT_PREFIX}}}:v2"),
            sid_ttl: DEFAULT_SID_TTL,
            subject_ttl: DEFAULT_SUBJECT_TTL,
        }
    }

    /// Key prefix (default `axess:logout`). The store puts it in a hash tag
    /// (`{<prefix>}`), so every key it writes lies in one cluster slot.
    ///
    /// # Errors
    ///
    /// [`SidPrefixError`] when `prefix` is empty or begins with `}`: the hash
    /// tag would then be empty, and the store's keys would lie in different
    /// cluster slots.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Result<Self, SidPrefixError> {
        self.stem = key_stem(&prefix.into())?;
        Ok(self)
    }

    /// Time to live of a `sid` mapping (default [`DEFAULT_SID_TTL`]), counted
    /// from the login. Nothing renews it, so a session that outlives it is no
    /// longer found by a logout token that names the `sid` alone, and a token
    /// for the `sid` of one that ended is taken for one about the subject.
    /// Set it past
    /// [`max_authenticated_age`](crate::session::SessionConfig::max_authenticated_age)
    /// where that is longer than its default or off, and with a cap past
    /// [`DEFAULT_SUBJECT_TTL`] raise
    /// [`with_subject_ttl`](Self::with_subject_ttl) too.
    #[must_use]
    pub fn with_sid_ttl(mut self, ttl: Duration) -> Self {
        self.sid_ttl = ttl;
        self
    }

    /// Time to live of a subject record (default [`DEFAULT_SUBJECT_TTL`]).
    #[must_use]
    pub fn with_subject_ttl(mut self, ttl: Duration) -> Self {
        self.subject_ttl = ttl;
        self
    }

    fn sid_key(&self, key: &SidKey) -> String {
        format!("{}:sid:{}:{}", self.stem, part(&key.0), part(&key.1))
    }

    fn subject_key(&self, issuer: &str, subject: &str) -> String {
        format!("{}:sub:{}:{}", self.stem, part(issuer), part(subject))
    }

    fn session_record_key(&self, session: &SessionKey) -> String {
        format!("{}{session}", self.sessions_stem())
    }

    fn sids_key(&self, session: &SessionKey) -> String {
        format!("{}:sids", self.session_record_key(session))
    }

    /// The sorted set of the sessions owed an end, and the hash of whom to
    /// end each for.
    fn owed_keys(&self) -> [String; 2] {
        [
            format!("{}:owed", self.stem),
            format!("{}:owed:who", self.stem),
        ]
    }

    /// The key of a noted logout.
    fn note_key(&self, key: &NoteKey) -> String {
        format!("{}:out:{}", self.stem, URL_SAFE_NO_PAD.encode(key))
    }

    /// The stem the scripts append `<key>:sids` to.
    fn sessions_stem(&self) -> String {
        format!("{}:ses:", self.stem)
    }

    async fn run<T: FromValue>(
        &self,
        script: &'static str,
        keys: Vec<String>,
        args: Vec<String>,
    ) -> Result<T, SidStoreError> {
        self.client.eval(script, keys, args).await.map_err(fail)
    }

    /// The entry a stored mapping names. Its session is a key's 64
    /// characters; any other text was not written by this store and fails
    /// the call.
    fn entry(record: &SidRecord) -> Result<SidEntry, SidStoreError> {
        Ok((
            record.u.parse::<UserId>().map_err(fail)?,
            record.s.parse::<SessionKey>().map_err(fail)?,
            from_micros(record.at),
        ))
    }

    fn tenant_of(record: &SidRecord) -> Option<TenantId> {
        record.t.as_deref().and_then(|t| t.parse().ok())
    }

    /// Whether a record recorded for `recorded` is visible to `scope`.
    fn visible(recorded: Option<&str>, scope: Option<&TenantId>) -> bool {
        match scope {
            None => true,
            Some(tenant) => recorded == Some(tenant.to_string().as_str()),
        }
    }

    async fn insert_record(
        &self,
        key: &SidKey,
        subject: &str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        at: Timestamp,
    ) -> Result<Option<SidRecord>, SidStoreError> {
        let record = SidRecord {
            sub: subject.to_string(),
            t: tenant.map(|t| t.to_string()),
            u: user.to_string(),
            s: session.to_string(),
            at: micros(at),
        };
        let json = serde_json::to_string(&record).map_err(fail)?;
        let [owed, owed_who] = self.owed_keys();
        let old: Option<String> = self
            .run(
                INSERT,
                vec![
                    self.sid_key(key),
                    self.sids_key(&session),
                    owed,
                    owed_who,
                    format!("{}:displaced", self.sid_key(key)),
                ],
                vec![
                    json,
                    secs(self.sid_ttl),
                    session.to_string(),
                    self.sessions_stem(),
                    micros(at).to_string(),
                    key.0.clone(),
                    secs(self.subject_ttl),
                    ANSWER_KEPT_SECS.to_owned(),
                ],
            )
            .await?;
        old.map(|o| serde_json::from_str(&o).map_err(fail))
            .transpose()
    }
}

impl SidStore for ValkeySidStore {
    fn insert_displacing<'a>(
        &'a self,
        key: SidKey,
        subject: &'a str,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
        inserted_at: Timestamp,
    ) -> SidFuture<'a, Option<DisplacedSid>> {
        Box::pin(async move {
            let Some(old) = self
                .insert_record(&key, subject, tenant, user, session, inserted_at)
                .await?
            else {
                return Ok(None);
            };
            let (user, session, at) = Self::entry(&old)?;
            Ok(Some(DisplacedSid {
                subject: old.sub.clone(),
                tenant: Self::tenant_of(&old),
                user,
                session,
                inserted_at: at,
            }))
        })
    }

    fn restore_if_vacant(
        &self,
        key: SidKey,
        displaced: DisplacedSid,
    ) -> SidFuture<'_, RestoreOutcome> {
        Box::pin(async move {
            let record = SidRecord {
                sub: displaced.subject,
                t: displaced.tenant.map(|t| t.to_string()),
                u: displaced.user.to_string(),
                s: displaced.session.to_string(),
                at: micros(displaced.inserted_at),
            };
            let json = serde_json::to_string(&record).map_err(fail)?;
            let [owed, owed_who] = self.owed_keys();
            let outcome: String = self
                .run(
                    RESTORE,
                    vec![
                        self.sid_key(&key),
                        self.session_record_key(&displaced.session),
                        self.sids_key(&displaced.session),
                        owed,
                        owed_who,
                    ],
                    vec![json, secs(self.sid_ttl), displaced.session.to_string()],
                )
                .await?;
            match outcome.as_str() {
                "restored" => Ok(RestoreOutcome::Restored),
                "taken" => Ok(RestoreOutcome::Taken),
                "gone" => Ok(RestoreOutcome::Gone),
                other => Err(SidStoreError(format!("unexpected reply {other:?}"))),
            }
        })
    }

    fn owed_ends_before(
        &self,
        cutoff: Timestamp,
        max: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        Box::pin(async move {
            let flat: Vec<String> = self
                .run(
                    OWED_BEFORE,
                    self.owed_keys().to_vec(),
                    vec![micros(cutoff).to_string(), max.to_string()],
                )
                .await?;
            let mut out = Vec::with_capacity(flat.len() / 2);
            for pair in flat.chunks(2) {
                let [session, who] = pair else { continue };
                let who: OwedRecord = serde_json::from_str(who).map_err(fail)?;
                out.push((
                    who.i,
                    who.u.parse::<UserId>().map_err(fail)?,
                    session.parse::<SessionKey>().map_err(fail)?,
                ));
            }
            Ok(out)
        })
    }

    fn settle_owed_end<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, bool> {
        Box::pin(async move {
            let settled: i64 = self
                .run(
                    SETTLE_OWED,
                    self.owed_keys().to_vec(),
                    vec![session.to_string()],
                )
                .await?;
            Ok(settled == 1)
        })
    }

    fn get<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Option<SidEntry>> {
        Box::pin(async move {
            Ok(match self.look_up(key, scope).await? {
                SidLookup::Mapped(entry) => Some(entry),
                SidLookup::Unmapped | SidLookup::OutOfScope => None,
            })
        })
    }

    fn look_up<'a>(
        &'a self,
        key: &'a SidKey,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, SidLookup> {
        Box::pin(async move {
            let raw: Option<String> = self.client.get(self.sid_key(key)).await.map_err(fail)?;
            let Some(raw) = raw else {
                return Ok(SidLookup::Unmapped);
            };
            let record: SidRecord = serde_json::from_str(&raw).map_err(fail)?;
            if !Self::visible(record.t.as_deref(), scope) {
                return Ok(SidLookup::OutOfScope);
            }
            Self::entry(&record).map(SidLookup::Mapped)
        })
    }

    fn remove_if_session<'a>(
        &'a self,
        key: &'a SidKey,
        session: &'a SessionKey,
    ) -> SidFuture<'a, Option<SidEntry>> {
        Box::pin(async move {
            let removed: Option<String> = self
                .run(
                    REMOVE_IF,
                    vec![self.sid_key(key)],
                    vec![session.to_string(), self.sessions_stem()],
                )
                .await?;
            let Some(raw) = removed else { return Ok(None) };
            let record: SidRecord = serde_json::from_str(&raw).map_err(fail)?;
            let entry = Self::entry(&record)?;
            self.forget_subject_session(&key.0, &entry.0, session)
                .await?;
            Ok(Some(entry))
        })
    }

    fn register_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        sid: Option<&'a str>,
        tenant: Option<TenantId>,
        user: UserId,
        session: SessionKey,
    ) -> SidFuture<'a, ()> {
        Box::pin(async move {
            let subject_key = self.subject_key(issuer, subject);
            let record_key = self.session_record_key(&session);
            let record = serde_json::to_string(&SessionRecord {
                i: issuer,
                u: user.to_string(),
                k: &subject_key,
            })
            .map_err(fail)?;
            let value = serde_json::to_string(&SubjectValue {
                u: user.to_string(),
                t: tenant.map(|t| t.to_string()),
                sid: sid.map(str::to_owned),
            })
            .map_err(fail)?;
            let _: i64 = self
                .run(
                    REGISTER,
                    vec![record_key, subject_key],
                    vec![
                        record,
                        value,
                        session.to_string(),
                        secs(self.subject_ttl),
                        self.sessions_stem(),
                    ],
                )
                .await?;
            Ok(())
        })
    }

    fn forget_subject_session<'a>(
        &'a self,
        issuer: &'a str,
        user: &'a UserId,
        session: &'a SessionKey,
    ) -> SidFuture<'a, bool> {
        Box::pin(async move {
            let forgot: i64 = self
                .run(
                    FORGET,
                    vec![self.session_record_key(session)],
                    vec![issuer.to_string(), user.to_string(), session.to_string()],
                )
                .await?;
            Ok(forgot == 1)
        })
    }

    fn subject_sessions<'a>(
        &'a self,
        issuer: &'a str,
        subject: &'a str,
        scope: Option<&'a TenantId>,
    ) -> SidFuture<'a, Vec<SubjectSession>> {
        Box::pin(async move {
            let flat: Vec<String> = self
                .client
                .hgetall(self.subject_key(issuer, subject))
                .await
                .map_err(fail)?;
            let mut out = Vec::new();
            for pair in flat.chunks(2) {
                let [session, value] = pair else { continue };
                let value: SubjectValue = serde_json::from_str(value).map_err(fail)?;
                if !Self::visible(value.t.as_deref(), scope) {
                    continue;
                }
                out.push(SubjectSession {
                    user: value.u.parse::<UserId>().map_err(fail)?,
                    session: session.parse::<SessionKey>().map_err(fail)?,
                    sid: value.sid,
                });
            }
            out.sort_unstable();
            Ok(out)
        })
    }

    fn sweep_subject_candidates(
        &self,
        _: usize,
    ) -> SidFuture<'_, Vec<(String, UserId, SessionKey)>> {
        // Subject records expire with their time to live.
        Box::pin(async { Ok(Vec::new()) })
    }

    fn remove_session<'a>(&'a self, session: &'a SessionKey) -> SidFuture<'a, usize> {
        Box::pin(async move {
            let removed: i64 = self
                .run(
                    REMOVE_SESSION,
                    vec![self.session_record_key(session), self.sids_key(session)],
                    vec![session.to_string()],
                )
                .await?;
            Ok(usize::try_from(removed).unwrap_or(0))
        })
    }

    fn mappings_before(&self, _: Timestamp, _: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn renew_mapping<'a>(
        &'a self,
        _: &'a SidKey,
        _: &'a SessionKey,
        _: Timestamp,
    ) -> SidFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn evict_oldest(&self, _: usize) -> SidFuture<'_, Vec<(SidKey, SidEntry)>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn mapping_count(&self) -> SidFuture<'_, usize> {
        Box::pin(async { Ok(0) })
    }

    fn note_logout<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: Option<&'a str>,
        scope: Option<&'a TenantId>,
        at: Timestamp,
    ) -> SidFuture<'a, ()> {
        Box::pin(async move {
            let keys = logout_note::keys_of_logout(issuer, sid, subject, scope);
            let kept = logout_note::RETENTION.whole_seconds().to_string();
            let _: i64 = self
                .run(
                    NOTE,
                    keys.iter().map(|key| self.note_key(key)).collect(),
                    vec![micros(at).to_string(), kept],
                )
                .await?;
            Ok(())
        })
    }

    fn logout_noted_after<'a>(
        &'a self,
        issuer: &'a str,
        sid: Option<&'a str>,
        subject: &'a str,
        tenant: Option<&'a TenantId>,
        after: Timestamp,
    ) -> SidFuture<'a, bool> {
        Box::pin(async move {
            let keys = logout_note::keys_of_login(issuer, sid, subject, tenant);
            let noted: Vec<Option<i64>> = self
                .run(
                    NOTED,
                    keys.iter().map(|key| self.note_key(key)).collect(),
                    Vec::new(),
                )
                .await?;
            Ok(noted.into_iter().flatten().any(|at| at > micros(after)))
        })
    }
}

/// A [`LogoutReplayLog`] on Valkey (or Redis). See the [module docs](self).
#[derive(Clone)]
pub struct ValkeyReplayLog {
    client: Client,
    prefix: String,
}

impl ValkeyReplayLog {
    /// A log on `client`, which the caller built and `init()`ed.
    pub fn new(client: Client) -> Self {
        Self {
            client,
            prefix: DEFAULT_PREFIX.to_string(),
        }
    }

    /// Key prefix (default `axess:logout`).
    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    fn key(&self, issuer: &str, jti: &str) -> String {
        format!("{}:jti:{}:{}", self.prefix, part(issuer), part(jti))
    }
}

fn replay_fail(e: impl std::fmt::Display) -> ReplayLogError {
    ReplayLogError(e.to_string())
}

impl LogoutReplayLog for ValkeyReplayLog {
    fn record<'a>(
        &'a self,
        issuer: &'a str,
        jti: &'a str,
        _: Timestamp,
    ) -> ReplayFuture<'a, Recorded> {
        Box::pin(async move {
            let verdict: String = self
                .client
                .eval(
                    RECORD_JTI,
                    vec![self.key(issuer, jti)],
                    vec![IN_FLIGHT_SECS.to_string(), call_mark(&SystemRng)],
                )
                .await
                .map_err(replay_fail)?;
            match verdict.as_str() {
                "new" => Ok(Recorded::New),
                "inflight" => Ok(Recorded::InFlight),
                "replay" => Ok(Recorded::Replay),
                other => Err(ReplayLogError(format!("unexpected reply {other:?}"))),
            }
        })
    }

    fn settle<'a>(&'a self, issuer: &'a str, jti: &'a str) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
            let _: () = self
                .client
                .set(
                    self.key(issuer, jti),
                    "s",
                    Some(Expiration::EX(
                        i64::try_from(JTI_RETENTION.as_secs()).unwrap_or(i64::MAX),
                    )),
                    None,
                    false,
                )
                .await
                .map_err(replay_fail)?;
            Ok(())
        })
    }

    fn forget<'a>(&'a self, issuer: &'a str, jti: &'a str) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
            let _: i64 = self
                .client
                .del(self.key(issuer, jti))
                .await
                .map_err(replay_fail)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod name_tests;

#[cfg(test)]
mod prefix_tests;

#[cfg(test)]
mod rights_tests;
