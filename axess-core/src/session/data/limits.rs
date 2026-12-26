//! The limits a session's custom data is held to, so that what an edit
//! accepts is what the store takes: the cap in bytes of JSON, and the room
//! the store's row leaves beside everything the library puts there itself.

use super::SessionData;
#[cfg(doc)]
use super::custom::KEPT_RECORDS;
use serde_json::Value;

/// The most bytes the library itself puts into a sealed row, an LDAP bind's
/// groups apart: every field of a session in its longest state, with names
/// of 256 bytes and sixteen distinct factors, the records it keeps in the
/// custom data ([`Own`]), and the seal. Counted by the tests, which build
/// that row and hold this number to its length.
///
/// The groups of an LDAP bind have no longest form, so each session is
/// measured with those it holds ([`CustomLimits::refusal`]) and a bind that
/// returns more than fit is refused ([`CustomLimits::refuses_groups`]).
pub(crate) const LIBRARY_ROW_BYTES: usize = 9_343 + if cfg!(feature = "oauth") { 339 } else { 0 };

/// What the name of their field adds to the groups of an LDAP bind.
const GROUPS_FIELD_BYTES: usize = 12;

/// How many objects and lists deep custom data may nest, the bag itself
/// counted. A row nested deeper is written and never read again: the
/// MessagePack reader gives up at 1,024 levels, two of which are the row's.
pub(crate) const MAX_CUSTOM_DEPTH: usize = 1_022;

/// The custom data as its limits measure it: without the records the library
/// keeps in the bag for the session as a whole ([`KEPT_RECORDS`]), the tenant
/// provider the session logged in through and the claim of the request that
/// finishes a login. The library writes those whatever room there is and
/// never clears them, so they are counted in [`LIBRARY_ROW_BYTES`].
struct Own<'a> {
    bag: &'a Value,
    /// A value measured as if the bag held it, in place of the key's own.
    added: Option<(&'a str, &'a Value)>,
}

impl<'a> Own<'a> {
    fn of(bag: &'a Value) -> Self {
        Self { bag, added: None }
    }

    /// Whether `key` of the bag is measured as the bag holds it.
    fn counts(&self, key: &str) -> bool {
        !super::custom::is_kept_record(key) && self.added.is_none_or(|(added, _)| added != key)
    }
}

impl serde::Serialize for Own<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        let empty = serde_json::Map::new();
        let bag = match self.bag {
            Value::Object(bag) => bag,
            _ if self.added.is_some() => &empty,
            other => return other.serialize(serializer),
        };
        let counted = || bag.iter().filter(|(key, _)| self.counts(key));
        let keys = counted().count() + usize::from(self.added.is_some());
        let mut own = serializer.serialize_map(Some(keys))?;
        for (key, value) in counted()
            .map(|(key, value)| (key.as_str(), value))
            .chain(self.added)
        {
            own.serialize_entry(key, value)?;
        }
        own.end()
    }
}

/// The limits a session's custom data is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CustomLimits {
    /// The most bytes of JSON (`max_custom_bytes`); zero is no cap.
    cap: usize,
    /// What the store's largest row leaves beside [`LIBRARY_ROW_BYTES`], for
    /// the custom data and an LDAP bind's groups. `None` for a store that
    /// states no largest row.
    room: Option<usize>,
}

/// Why custom data is refused: the measure that is past its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// What was measured, for the log line.
    pub(crate) measure: &'static str,
    pub(crate) size: usize,
    pub(crate) max: usize,
}

impl Refusal {
    fn past(measure: &'static str, size: usize, max: usize) -> Option<Self> {
        (size > max).then_some(Self { measure, size, max })
    }
}

impl CustomLimits {
    /// The cap alone (zero is no cap), for a session with no store behind
    /// it or one that states no largest row.
    pub(crate) const fn cap(cap: usize) -> Self {
        Self { cap, room: None }
    }

    /// The limits under a store whose largest sealed row is `row` bytes, or
    /// the refusal of a cap that such a row cannot hold beside what the
    /// library puts into it, with every number named.
    pub(crate) fn within_row(cap: usize, row: Option<usize>) -> Result<Self, String> {
        let Some(row) = row else {
            return Ok(Self::cap(cap));
        };
        let needed = cap.saturating_add(LIBRARY_ROW_BYTES);
        if needed > row {
            return Err(format!(
                "SessionConfig: max_custom_bytes ({cap} bytes) and the most the library itself \
                 puts into a session row ({LIBRARY_ROW_BYTES} bytes) are {needed} bytes, and the \
                 session store takes rows of at most {row} bytes: custom data a session accepts \
                 could not be stored. Raise the store's limit (with_max_payload) or lower the cap \
                 (with_max_custom_bytes)"
            ));
        }
        Ok(Self {
            cap,
            room: Some(row - LIBRARY_ROW_BYTES),
        })
    }

    /// The limit the custom data of `data` is past, if any.
    pub(crate) fn refusal(&self, data: &SessionData) -> Option<Refusal> {
        self.judge(data, None)
    }

    /// The limit the custom data of `data` would be past with `value` under
    /// `key`, if any. Nothing is copied to know it.
    pub(crate) fn refusal_with(
        &self,
        data: &SessionData,
        key: &str,
        value: &Value,
    ) -> Option<Refusal> {
        self.judge(data, Some((key, value)))
    }

    fn judge(&self, data: &SessionData, added: Option<(&str, &Value)>) -> Option<Refusal> {
        let custom = Own {
            bag: &data.custom,
            added,
        };
        // First, because the two measures below walk as deep as the data.
        let of_added = added.map_or(0, |(_, value)| 1 + depth_within(value, MAX_CUSTOM_DEPTH));
        let nesting = depth_within(&data.custom, MAX_CUSTOM_DEPTH + 1).max(of_added);
        if let Some(refusal) = Refusal::past("levels of nesting", nesting, MAX_CUSTOM_DEPTH) {
            return Some(refusal);
        }
        if self.cap > 0
            && let Some(refusal) =
                Refusal::past("JSON bytes", super::json_byte_len(&custom), self.cap)
        {
            return Some(refusal);
        }
        let room = self.room?;
        let groups = data.auth_state.held_ldap_groups().map_or(0, groups_bytes);
        let left = room.saturating_sub(groups);
        Refusal::past("stored bytes", stored_byte_len(&custom), left)
    }

    /// Why the store's row cannot hold `groups`, the memberships an LDAP
    /// bind returned, beside the custom data of `data` and all the cap lets
    /// it still hold; `None` when it can.
    #[cfg(any(test, feature = "ldap"))]
    pub(crate) fn refuses_groups(&self, data: &SessionData, groups: &[String]) -> Option<Refusal> {
        let room = self.room?;
        let custom = self.cap.max(stored_byte_len(&Own::of(&data.custom)));
        let left = room.saturating_sub(custom);
        Refusal::past("stored bytes", groups_bytes(groups), left)
    }

    /// Clear custom data past the cap (zero is no cap), and answer whether
    /// anything was cleared. Every write of a session applies it to what it
    /// loaded: data stored under a higher cap is not carried on. No edit of
    /// a session leaves data past the cap. The records the library keeps for
    /// the session as a whole are neither counted nor cleared.
    pub(crate) fn clear_past_cap(&self, custom: &mut Value) -> bool {
        self.take_past_cap(custom).is_some()
    }

    /// [`clear_past_cap`](Self::clear_past_cap), answering the bag as it was.
    pub(crate) fn take_past_cap(&self, custom: &mut Value) -> Option<Value> {
        if self.cap == 0 || custom.is_null() {
            return None;
        }
        let custom_size = super::json_byte_len(&Own::of(custom));
        if custom_size <= self.cap {
            return None;
        }
        tracing::warn!(
            custom_size,
            max = self.cap,
            "session custom data exceeds size limit; clearing custom data"
        );
        let cleared = std::mem::take(custom);
        super::carry_records(&cleared, custom);
        Some(cleared)
    }
}

/// How many objects and lists deep `value` nests, looked for down to `most`
/// levels and answered as `most` when it goes on below them.
fn depth_within(value: &Value, most: usize) -> usize {
    let Some(below) = most.checked_sub(1) else {
        return 0;
    };
    let deepest = |inner: Option<usize>| 1 + inner.unwrap_or(0);
    match value {
        Value::Array(items) => deepest(items.iter().map(|v| depth_within(v, below)).max()),
        Value::Object(map) => deepest(map.values().map(|v| depth_within(v, below)).max()),
        _ => 0,
    }
}

/// Counts the bytes written to it.
pub(super) struct Count(pub(super) usize);

impl std::io::Write for Count {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Length in bytes of `value` in a stored row, which is MessagePack,
/// counted without building it. It follows neither from the JSON length nor
/// from the shape alone: a fraction is nine bytes stored and may be three
/// characters of JSON.
#[cfg(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
))]
fn stored_byte_len(value: &impl serde::Serialize) -> usize {
    let mut count = Count(0);
    let mut row = rmp_serde::Serializer::new(&mut count).with_struct_map();
    // A value the row's encoder refuses is one no row holds.
    match value.serialize(&mut row) {
        Ok(()) => count.0,
        Err(_) => usize::MAX,
    }
}

/// Without a store of this library built in there is no MessagePack encoder
/// either: a store of the application's own that states its largest row is
/// held to the most the encoding could take.
#[cfg(not(any(
    test,
    feature = "sqlite",
    feature = "sqlite-unbundled",
    feature = "postgres",
    feature = "mysql",
    feature = "valkey"
)))]
fn stored_byte_len(value: &impl serde::Serialize) -> usize {
    most_stored_bytes(value)
}

/// The most bytes a bag can take in MessagePack, from its length as JSON.
/// A fraction grows most: `1.5` and the comma behind it are four characters
/// and nine bytes. Five bytes for every two characters leave room for the
/// headers of the lists it is in.
#[cfg(any(
    test,
    not(any(
        feature = "sqlite",
        feature = "sqlite-unbundled",
        feature = "postgres",
        feature = "mysql",
        feature = "valkey"
    ))
))]
fn most_stored_bytes(value: &impl serde::Serialize) -> usize {
    super::json_byte_len(value).saturating_mul(5).div_ceil(2)
}

/// Length in bytes of an LDAP bind's `groups` in a stored row: their field,
/// the header of the list, and each name behind its own.
fn groups_bytes(groups: &[String]) -> usize {
    let list = match groups.len() {
        0..16 => 1,
        16..65_536 => 3,
        _ => 5,
    };
    let name = |name: &String| {
        name.len()
            + match name.len() {
                0..32 => 1,
                32..256 => 2,
                256..65_536 => 3,
                _ => 5,
            }
    };
    GROUPS_FIELD_BYTES + list + groups.iter().map(name).sum::<usize>()
}

#[cfg(test)]
mod tests;
