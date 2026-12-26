//! The session data a request holds, shared with the row it was loaded from
//! until one of the two changes.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, LazyLock};

use crate::session::data::SessionData;

/// What a fresh guest holds before anything is changed.
static GUEST: LazyLock<SessionData> = LazyLock::new(SessionData::default);

/// Session data that a clone shares and a change copies.
///
/// A request keeps the row as it was loaded beside the data it works on: the
/// row is the base its changes are merged from. Most requests change nothing,
/// so the two are one value until the first borrow for writing, which gives
/// the writer a copy of its own ([`Arc::make_mut`]). The other holder never
/// sees the change.
///
/// A borrow for writing copies whether or not anything is then written, so
/// code that every request runs reads first and borrows for writing only to
/// change a value.
///
/// `None` is a fresh guest's data, unchanged so far: an anonymous request
/// allocates nothing for it.
#[derive(Clone, Default)]
pub(crate) struct HeldData(Option<Arc<SessionData>>);

impl HeldData {
    /// The data itself, copied only when another holder shares it.
    #[cfg(any(feature = "device-keys", test))]
    pub(crate) fn into_inner(self) -> SessionData {
        self.0.map(Arc::unwrap_or_clone).unwrap_or_default()
    }

    /// Whether the two are one value, of which no copy was made.
    #[cfg(any(feature = "device", test))]
    pub(crate) fn shares_with(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(one), Some(two)) => Arc::ptr_eq(one, two),
            (one, two) => one.is_none() && two.is_none(),
        }
    }
}

impl From<SessionData> for HeldData {
    fn from(data: SessionData) -> Self {
        Self(Some(Arc::new(data)))
    }
}

impl Deref for HeldData {
    type Target = SessionData;

    fn deref(&self) -> &SessionData {
        self.0.as_deref().unwrap_or(&GUEST)
    }
}

impl DerefMut for HeldData {
    fn deref_mut(&mut self) -> &mut SessionData {
        Arc::make_mut(self.0.get_or_insert_default())
    }
}

#[cfg(test)]
mod tests;
