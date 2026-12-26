//! The group search after a bind: its configuration and its bounds.

use std::num::NonZeroU32;
use std::time::Duration;

use super::{LdapError, directory_text, expand_group_filter};

/// Configuration for LDAP group membership searches after a successful bind.
///
/// The search is bounded. The directory is asked to return at most
/// [`size_limit`](Self::size_limit) entries and to spend at most the
/// provider's [`connection_timeout`](super::LdapProviderConfig::connection_timeout),
/// in whole seconds rounded up, and the provider stops reading at the first
/// entry past the size limit whatever the directory sends. The groups may
/// feed a deny decision, so a result cut short is never returned in part: a
/// directory's `sizeLimitExceeded` or `timeLimitExceeded`, or an entry past
/// the size limit, fails the bind with [`LdapError::Search`] and is logged
/// at warn. A directory may hold a lower limit of its own, and its answer
/// does not say which limit was met, so such a refusal carries the
/// directory's text beside the limit sent.
#[derive(Debug, Clone)]
pub struct LdapGroupSearch {
    /// Base DN for the group search (e.g. `"ou=groups,dc=example,dc=com"`).
    pub base_dn: String,
    /// LDAP search filter. `{dn}` is replaced with the user's bind DN,
    /// `{user}` with the user identifier.
    /// Example: `"(member={dn})"` or `"(memberUid={user})"`.
    pub filter_template: String,
    /// Attribute containing the group name (e.g. `"cn"`).
    pub group_attr: String,
    /// The most entries the search may return, and so the most groups a
    /// login carries. Default:
    /// [`DEFAULT_SIZE_LIMIT`](Self::DEFAULT_SIZE_LIMIT). A limit above the
    /// protocol's largest, 2147483647, is that largest.
    pub size_limit: NonZeroU32,
}

impl LdapGroupSearch {
    /// The size limit [`new`](Self::new) sets: 1000 entries.
    pub const DEFAULT_SIZE_LIMIT: NonZeroU32 = NonZeroU32::new(1000).unwrap();

    /// A group search under `base_dn` with `filter_template`, naming each
    /// group by `group_attr`, at the
    /// [`DEFAULT_SIZE_LIMIT`](Self::DEFAULT_SIZE_LIMIT).
    pub fn new(
        base_dn: impl Into<String>,
        filter_template: impl Into<String>,
        group_attr: impl Into<String>,
    ) -> Self {
        Self {
            base_dn: base_dn.into(),
            filter_template: filter_template.into(),
            group_attr: group_attr.into(),
            size_limit: Self::DEFAULT_SIZE_LIMIT,
        }
    }

    /// Set the most entries the search may return; see
    /// [`size_limit`](Self::size_limit).
    pub fn with_size_limit(mut self, size_limit: NonZeroU32) -> Self {
        self.size_limit = size_limit;
        self
    }
}

/// The largest size or time limit the protocol carries (RFC 4511 `maxInt`).
const LDAP_MAX_INT: u32 = 2_147_483_647;

/// `sizeLimitExceeded` (RFC 4511 appendix A): the directory stopped the
/// search at its size limit and sent only part of the result.
const RC_SIZE_LIMIT_EXCEEDED: u32 = 4;

/// `timeLimitExceeded` (RFC 4511 appendix A): the directory stopped the
/// search at its time limit and sent only part of the result.
const RC_TIME_LIMIT_EXCEEDED: u32 = 3;

/// The search's size limit as the protocol carries it.
fn protocol_size_limit(size_limit: NonZeroU32) -> u32 {
    size_limit.get().min(LDAP_MAX_INT)
}

/// The directory's time limit for a search, in seconds: `timeout` rounded
/// up, never zero (which asks for no limit), and at most the protocol's
/// largest.
pub(super) fn server_time_limit(timeout: Duration) -> u32 {
    let seconds = timeout
        .as_secs()
        .saturating_add(u64::from(timeout.subsec_nanos() > 0));
    u32::try_from(seconds).map_or(LDAP_MAX_INT, |s| s.clamp(1, LDAP_MAX_INT))
}

/// A limit as `ldap3`'s search options take it. Every limit is at most
/// [`LDAP_MAX_INT`], which is `i32::MAX`.
fn search_option(limit: u32) -> i32 {
    i32::try_from(limit).unwrap_or(i32::MAX)
}

/// The refusal of a group search with an entry past its size limit, logged
/// with the limit.
fn size_limit_reached(size_limit: u32) -> LdapError {
    tracing::warn!(
        target: "axess::factors::ldap",
        size_limit,
        "LDAP group search refused: the directory holds more entries than the size limit",
    );
    LdapError::Search(format!(
        "the group search met its size limit of {size_limit} entries"
    ))
}

/// The directory's text as the end of a refusal: after a colon, or nothing
/// when the directory wrote none.
fn directory_said(text: &str) -> String {
    if text.is_empty() {
        String::new()
    } else {
        format!(": {text}")
    }
}

/// The refusal of a group search the directory ended with
/// `sizeLimitExceeded`: at the limit sent, or at a lower one of its own,
/// which its answer does not tell apart. Logged with the limit sent and
/// the directory's text.
fn directory_size_limit(size_limit: u32, text: &str) -> LdapError {
    let text = directory_text(text);
    tracing::warn!(
        target: "axess::factors::ldap",
        size_limit,
        directory_text = %text,
        "LDAP group search refused: the directory answered sizeLimitExceeded, at the size limit sent or a lower one of its own",
    );
    LdapError::Search(format!(
        "the directory answered sizeLimitExceeded, at the size limit sent ({size_limit} entries) or a lower one of its own{}",
        directory_said(&text)
    ))
}

/// The refusal of a group search the directory ended with
/// `timeLimitExceeded`. The step timeout ends no later than the limit sent,
/// so the limit met is in practice a shorter one of the directory's own.
/// Logged with the limit sent and the directory's text.
fn directory_time_limit(time_limit_seconds: u32, text: &str) -> LdapError {
    let text = directory_text(text);
    tracing::warn!(
        target: "axess::factors::ldap",
        time_limit_seconds,
        directory_text = %text,
        "LDAP group search refused: the directory answered timeLimitExceeded, at the time limit sent or a shorter one of its own",
    );
    LdapError::Search(format!(
        "the directory answered timeLimitExceeded, at the time limit sent ({time_limit_seconds} s) or a shorter one of its own{}",
        directory_said(&text)
    ))
}

/// A failed search, with the directory's text escaped and cut.
fn search_failed(error: ldap3::LdapError) -> LdapError {
    LdapError::Search(directory_text(&error.to_string()))
}

/// Run `search` on the bound connection, bounded as [`LdapGroupSearch`]
/// says, the directory's time limit taken from `timeout`: a result cut
/// short is refused, never returned in part.
pub(super) async fn search_groups(
    search: &LdapGroupSearch,
    timeout: Duration,
    ldap: &mut ldap3::Ldap,
    bind_dn: &str,
    identifier: &str,
) -> Result<Vec<String>, LdapError> {
    // RFC 4515: escape special characters in user-controlled values
    // before substituting into LDAP search filters.
    let filter = expand_group_filter(&search.filter_template, bind_dn, identifier);
    let size_limit = protocol_size_limit(search.size_limit);
    let time_limit = server_time_limit(timeout);
    let options = ldap3::SearchOptions::new()
        .sizelimit(search_option(size_limit))
        .timelimit(search_option(time_limit));

    // Read entry by entry, so no more than the size limit is ever held,
    // whether or not the directory honours the limit it was sent.
    let mut stream = ldap
        .with_search_options(options)
        .streaming_search_with(
            ldap3::adapters::EntriesOnly::new(),
            &search.base_dn,
            ldap3::Scope::Subtree,
            &filter,
            vec![search.group_attr.as_str()],
        )
        .await
        .map_err(search_failed)?;
    let mut entries = 0u32;
    let mut groups = Vec::new();
    let mut unnamed = 0u32;
    while let Some(entry) = stream.next().await.map_err(search_failed)? {
        entries += 1;
        if entries > size_limit {
            return Err(size_limit_reached(size_limit));
        }
        // The directory answers in the spelling of its schema, and an
        // attribute's name is the same in any case (RFC 4512 section 2.5).
        let entry = ldap3::SearchEntry::construct(entry);
        let name = entry
            .attrs
            .into_iter()
            .find(|(attr, _)| attr.eq_ignore_ascii_case(&search.group_attr))
            .and_then(|(_, values)| values.into_iter().next());
        match name {
            Some(group) => groups.push(group),
            None => unnamed += 1,
        }
    }
    if unnamed > 0 {
        tracing::warn!(
            unnamed,
            attribute = %search.group_attr,
            "the directory answered groups without a readable value of the group attribute; \
             they are left out of the user's groups"
        );
    }

    let done = stream.finish().await;
    match done.rc {
        RC_SIZE_LIMIT_EXCEEDED => Err(directory_size_limit(size_limit, &done.text)),
        RC_TIME_LIMIT_EXCEEDED => Err(directory_time_limit(time_limit, &done.text)),
        _ => done.success().map(|_| groups).map_err(search_failed),
    }
}
