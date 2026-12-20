//! Human principals: users authenticated through an interactive session.
//!
//! axess-core's `SessionResolver` builds one from an authenticated
//! `AuthSession`; with a session type of your own, implement
//! [`PrincipalResolver`](crate::PrincipalResolver). A session that has not
//! completed authentication yields no principal.

use std::collections::BTreeMap;

use crate::{SessionKey, TenantId, UserId};

/// A human user authenticated through an interactive session.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HumanPrincipal {
    /// The authenticated user.
    pub user_id: UserId,
    /// Tenant the user is acting within.
    pub tenant_id: TenantId,
    /// The key of the session, when the principal was built from an HTTP
    /// request: the name the session's records carry, never the value its
    /// cookie carries. `None` for a background task or a replay.
    ///
    /// Serialised as `session_id`. A stored principal that holds a session
    /// id there reads as the key of that id, which names no live session.
    #[cfg_attr(
        feature = "serde",
        serde(
            rename = "session_id",
            default,
            deserialize_with = "SessionKey::deserialize_recorded_option"
        )
    )]
    pub session_key: Option<SessionKey>,
    /// The administrator acting in this user's name, for a principal built
    /// from an impersonated session; `None` for the user's own.
    pub impersonator: Option<UserId>,
    /// Arbitrary key-value metadata supplied by the resolver.
    pub attributes: BTreeMap<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_principal_constructs_with_minimal_fields() {
        let h = HumanPrincipal {
            user_id: UserId::from_bytes([3u8; 16]),
            tenant_id: TenantId::from_bytes([4u8; 16]),
            session_key: None,
            impersonator: None,
            attributes: BTreeMap::new(),
        };
        assert!(h.session_key.is_none());
        assert!(h.attributes.is_empty());
    }

    #[cfg(feature = "serde")]
    #[test]
    fn human_principal_serde_round_trip() {
        let h = HumanPrincipal {
            user_id: UserId::from_bytes([5u8; 16]),
            tenant_id: TenantId::from_bytes([6u8; 16]),
            session_key: Some(SessionKey::of(&crate::SessionId::from_bytes([7u8; 16]))),
            impersonator: None,
            attributes: BTreeMap::new(),
        };
        let json = serde_json::to_string(&h).unwrap();
        let back: HumanPrincipal = serde_json::from_str(&json).unwrap();
        assert_eq!(h, back);
    }

    /// The JSON of a principal with `session` under its stored name,
    /// `session_id`.
    #[cfg(feature = "serde")]
    fn principal_json(session: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "user_id": UserId::from_bytes([5u8; 16]),
            "tenant_id": TenantId::from_bytes([6u8; 16]),
            "session_id": session,
            "impersonator": null,
            "attributes": {},
        })
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_principal_names_its_session_by_the_64_characters_of_its_key() {
        let key = SessionKey::of(&crate::SessionId::from_bytes([8u8; 16]));
        let h = HumanPrincipal {
            user_id: UserId::from_bytes([5u8; 16]),
            tenant_id: TenantId::from_bytes([6u8; 16]),
            session_key: Some(key),
            impersonator: None,
            attributes: BTreeMap::new(),
        };
        let json = serde_json::to_value(&h).unwrap();
        assert_eq!(json["session_id"], serde_json::json!(key.to_string()));
        assert_eq!(json["session_id"].as_str().map(str::len), Some(64));
        assert!(
            json.get("session_key").is_none(),
            "the key is stored under the field's earlier name alone: {json}"
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_principal_an_earlier_release_serialised_reads_its_session_id_as_the_key_of_that_id() {
        let id = crate::SessionId::from_bytes([9u8; 16]);
        let read: HumanPrincipal =
            serde_json::from_value(principal_json(serde_json::json!(id.to_string()))).unwrap();
        assert_eq!(read.session_key, Some(SessionKey::of(&id)));

        let key = SessionKey::of(&id);
        let read: HumanPrincipal =
            serde_json::from_value(principal_json(serde_json::json!(key.to_string()))).unwrap();
        assert_eq!(read.session_key, Some(key));

        let read: HumanPrincipal =
            serde_json::from_value(principal_json(serde_json::Value::Null)).unwrap();
        assert_eq!(read.session_key, None);
        let mut missing = principal_json(serde_json::Value::Null);
        missing.as_object_mut().unwrap().remove("session_id");
        let read: HumanPrincipal = serde_json::from_value(missing).unwrap();
        assert_eq!(read.session_key, None);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_principal_whose_session_is_neither_a_key_nor_an_id_is_refused() {
        let upper = SessionKey::of(&crate::SessionId::from_bytes([9u8; 16]))
            .to_string()
            .to_uppercase();
        for text in ["", "a session", "0123456789abcdef", upper.as_str()] {
            assert!(
                serde_json::from_value::<HumanPrincipal>(principal_json(serde_json::json!(text)))
                    .is_err(),
                "{text:?} is not read as a session"
            );
        }
    }
}
