//! How deep the types of a JSON schema nest once Cedar puts each common type
//! in place of the references to it, measured before Cedar reads the schema.
//!
//! Cedar resolves a reference to a common type by putting the type's
//! definition in its place, and builds, compares and drops the types it gets
//! by recursion. A chain of common types, each a record holding a reference
//! to the next, is JSON a few levels deep that Cedar turns into a type as
//! deep as the chain, and a chain long enough exhausts the stack of the
//! thread reading the schema. Cedar has no depth limit for a schema, so
//! [`check`] walks the JSON first, with no more recursion than the limit.

use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

use crate::authz::error::AuthzError;

/// Refuses `schema_json` with [`AuthzError::SchemaParse`] when one of its
/// types, with each common type it names put in place, nests deeper than
/// `limit` levels, counting a level for each record, set and reference to a
/// common type.
///
/// The types measured are every common type, entity shape, entity tags and
/// action context, the ones Cedar builds. Text that is not a JSON object,
/// and a part of one this walk does not recognise, passes: Cedar reads the
/// schema next and refuses it with its own error. So does a cycle of common
/// types, which Cedar refuses.
pub(super) fn check(schema_json: &str, limit: usize) -> Result<(), AuthzError> {
    let Ok(Value::Object(namespaces)) = serde_json::from_str::<Value>(schema_json) else {
        return Ok(());
    };
    let mut walk = Walk::new(&namespaces, limit);
    for (namespace, body) in &namespaces {
        for (name, _) in section(body, "commonTypes") {
            let full = qualified(namespace, name);
            walk.common(&full, 0)
                .map_err(|TooDeep| walk.refusal(&format!("the common type `{full}`")))?;
        }
        for (name, entity) in section(body, "entityTypes") {
            for part in ["shape", "tags"] {
                if let Some(ty) = entity.get(part) {
                    walk.depth(ty, namespace, 0).map_err(|TooDeep| {
                        walk.refusal(&format!("the {part} of `{}`", qualified(namespace, name)))
                    })?;
                }
            }
        }
        for (name, action) in section(body, "actions") {
            if let Some(context) = action.get("appliesTo").and_then(|to| to.get("context")) {
                walk.depth(context, namespace, 0).map_err(|TooDeep| {
                    let action = qualified(namespace, &format!("Action::{name:?}"));
                    walk.refusal(&format!("the context of `{action}`"))
                })?;
            }
        }
    }
    Ok(())
}

/// A type nests deeper than the limit.
struct TooDeep;

/// The entries of the object at `key` of a namespace, or none.
fn section<'a>(namespace: &'a Value, key: &str) -> impl Iterator<Item = (&'a String, &'a Value)> {
    namespace
        .get(key)
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
}

/// `name` in `namespace`, as Cedar writes it in full: `NS::name`, or `name`
/// in the empty namespace.
fn qualified(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_owned()
    } else {
        format!("{namespace}::{name}")
    }
}

struct Walk<'a> {
    /// Each common type by its full name, with the namespace it is defined
    /// in, where the references in its definition resolve.
    common: HashMap<String, (&'a str, &'a Value)>,
    /// Each entity type by its full name.
    entities: HashSet<String>,
    /// The depth of each common type's definition measured so far, `None`
    /// while it is being measured.
    measured: HashMap<String, Option<usize>>,
    limit: usize,
}

impl<'a> Walk<'a> {
    fn new(namespaces: &'a Map<String, Value>, limit: usize) -> Self {
        let mut common = HashMap::new();
        let mut entities = HashSet::new();
        for (namespace, body) in namespaces {
            for (name, definition) in section(body, "commonTypes") {
                common.insert(qualified(namespace, name), (namespace.as_str(), definition));
            }
            for (name, _) in section(body, "entityTypes") {
                entities.insert(qualified(namespace, name));
            }
        }
        Self {
            common,
            entities,
            measured: HashMap::new(),
            limit,
        }
    }

    fn refusal(&self, what: &str) -> AuthzError {
        AuthzError::SchemaParse(format!(
            "{what} nests deeper than {} levels, counting each record, set and \
             reference to a common type",
            self.limit
        ))
    }

    /// The depth of `ty`, a type written in `namespace` that stands `above`
    /// levels deep in the type being measured.
    fn depth(&mut self, ty: &'a Value, namespace: &'a str, above: usize) -> Result<usize, TooDeep> {
        let Some(kind) = ty.get("type").and_then(Value::as_str) else {
            return Ok(0);
        };
        match kind {
            "String" | "Long" | "Boolean" | "Entity" | "Extension" => Ok(0),
            "Set" => {
                let level = self.level(above)?;
                match ty.get("element") {
                    Some(element) => Ok(1 + self.depth(element, namespace, level)?),
                    None => Ok(1),
                }
            }
            "Record" => {
                let level = self.level(above)?;
                let mut deepest = 0;
                let attributes = ty.get("attributes").and_then(Value::as_object);
                for attribute in attributes.into_iter().flat_map(Map::values) {
                    deepest = deepest.max(self.depth(attribute, namespace, level)?);
                }
                Ok(1 + deepest)
            }
            "EntityOrCommon" => match ty.get("name").and_then(Value::as_str) {
                Some(name) => self.reference(name, namespace, true, above),
                None => Ok(0),
            },
            name => self.reference(name, namespace, false, above),
        }
    }

    /// The depth of a reference to `name` written in `namespace`: a level of
    /// its own and the common type it resolves to, or nothing when it names
    /// an entity type or nothing at all.
    fn reference(
        &mut self,
        name: &str,
        namespace: &str,
        entity_too: bool,
        above: usize,
    ) -> Result<usize, TooDeep> {
        let Some(full) = self.resolve(name, namespace, entity_too) else {
            return Ok(0);
        };
        let level = self.level(above)?;
        Ok(1 + self.common(&full, level)?)
    }

    /// The common type `name` written in `namespace` resolves to, as Cedar
    /// resolves it: a name with a namespace stands for itself, and a name
    /// without one for the type in `namespace` if there is one, and else for
    /// the type in the empty namespace. `None` when the name resolves to an
    /// entity type first (`entity_too`, a reference that may name either) or
    /// to nothing.
    fn resolve(&self, name: &str, namespace: &str, entity_too: bool) -> Option<String> {
        let own =
            (!name.contains("::") && !namespace.is_empty()).then(|| qualified(namespace, name));
        for candidate in own.into_iter().chain([name.to_owned()]) {
            if self.common.contains_key(&candidate) {
                return Some(candidate);
            }
            if entity_too && self.entities.contains(&candidate) {
                return None;
            }
        }
        None
    }

    /// The depth of the common type `full`'s definition, standing `above`
    /// levels deep. Each definition is walked once; a cycle counts nothing,
    /// as Cedar refuses it.
    fn common(&mut self, full: &str, above: usize) -> Result<usize, TooDeep> {
        match self.measured.get(full) {
            Some(Some(depth)) if above + depth > self.limit => Err(TooDeep),
            Some(Some(depth)) => Ok(*depth),
            Some(None) => Ok(0),
            None => {
                let Some(&(namespace, definition)) = self.common.get(full) else {
                    return Ok(0);
                };
                self.measured.insert(full.to_owned(), None);
                let depth = self.depth(definition, namespace, above)?;
                self.measured.insert(full.to_owned(), Some(depth));
                Ok(depth)
            }
        }
    }

    /// The level a record, set or reference standing `above` levels deep
    /// takes, unless that is past the limit.
    fn level(&self, above: usize) -> Result<usize, TooDeep> {
        if above < self.limit {
            Ok(above + 1)
        } else {
            Err(TooDeep)
        }
    }
}
