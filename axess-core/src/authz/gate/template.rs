//! What a resource template is: `Type:{name}`, whose id is that one path
//! parameter's value taken whole, or `Type:literal`. [`ResourceTemplate`]
//! asserts it in its one constructor, which `require_authz!` calls in a
//! `const`, so a template that is not one fails to compile; the gate splits
//! a template once, where it is built.

/// Index of the `:` that separates the entity type from the id in a
/// resource template: the first colon that is not half of a `::`.
pub(super) const fn type_id_separator(template: &str) -> Option<usize> {
    let bytes = template.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':' {
            if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                i += 2;
                continue;
            }
            return Some(i);
        }
        i += 1;
    }
    None
}

/// The refusal of a template that is not a resource template: what is
/// wrong with it, the shape a resource takes, and where a tenant goes.
macro_rules! template_fault {
    ($fault:literal) => {
        concat!(
            "the resource template ",
            $fault,
            ": a resource is `Type:{name}`, whose id is that one path parameter's value \
             taken whole, or `Type:literal`; to scope a resource by tenant, move the tenant \
             into the entity and compare it in the policy"
        )
    };
}

/// Why `template` is not a resource template, or `None` when it is one.
///
/// A resource template is `Type:{name}` or `Type:literal`:
///
/// - the type runs to the first `:` that is not half of a `::`, and is a
///   Cedar name: ASCII identifiers joined by `::`, none of them a reserved
///   word, with no brace;
/// - the id is either exactly one placeholder, `{name}` with `name` an ASCII
///   identifier and nothing before or after it, or a literal: a text that is
///   not empty and holds no brace.
///
/// So no template joins two values, or a value and a text, into an id, and
/// none takes a value from the session (`{$tenant}`, `{$user}`): every id of
/// a type is one request value or one literal.
pub(crate) const fn resource_template_fault(template: &str) -> Option<&'static str> {
    let Some(separator) = type_id_separator(template) else {
        return Some(template_fault!("has no `:` between its type and its id"));
    };
    let bytes = template.as_bytes();
    if has_brace(bytes, 0, separator) {
        return Some(template_fault!("has a placeholder in its type"));
    }
    if !is_cedar_name(bytes, 0, separator) {
        return Some(template_fault!(
            "has a type that is not a Cedar name (identifiers joined by `::`, none of them a reserved word)"
        ));
    }
    id_fault(bytes, separator + 1)
}

/// A resource template, checked: `Type:{name}` when `PATH` is `true`, whose
/// id is the value of the path parameter `name` taken whole, or
/// `Type:literal` when it is `false`. `PATH` is in the type, so a gate that
/// reads a path parameter is a type of its own, which attaches only where
/// its route's path is known.
///
/// [`checked`](Self::checked) is the one constructor. `require_authz!` calls
/// it in a `const`, where a template that is not one fails to compile:
///
/// ```
/// use axess_core::authz::gate::{ResourceTemplate, has_path_placeholder};
///
/// const DOCUMENT: ResourceTemplate<true> = ResourceTemplate::checked("Document:{id}");
/// const TENANT: ResourceTemplate<false> = ResourceTemplate::checked("Platform:tenant");
/// assert!(has_path_placeholder("Document:{id}"));
/// assert!(!has_path_placeholder("Platform:tenant"));
/// ```
///
/// ```compile_fail
/// use axess_core::authz::gate::ResourceTemplate;
///
/// // A placeholder under `false`: the gate would read a parameter its type
/// // says it does not.
/// const DOCUMENT: ResourceTemplate<false> = ResourceTemplate::checked("Document:{id}");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceTemplate<const PATH: bool> {
    template: &'static str,
}

impl<const PATH: bool> ResourceTemplate<PATH> {
    /// The template `template`, checked: it is a resource template (see
    /// [`ResourceTemplate`]), and its id is a path placeholder exactly when
    /// `PATH` is `true`.
    ///
    /// # Panics
    ///
    /// When `template` is not a resource template, naming its fault and the
    /// shape a resource takes, and when `PATH` does not say whether its id
    /// is a placeholder. In a `const` the panic is a compile error; called
    /// at run time it panics where the router is built, before any request.
    pub const fn checked(template: &'static str) -> Self {
        if let Some(fault) = resource_template_fault(template) {
            panic!("{}", fault);
        }
        if has_path_placeholder(template) != PATH {
            if PATH {
                panic!(
                    "ResourceTemplate<true> takes a template whose id is a path placeholder, \
                     `Type:{{name}}`; this template's id is a literal: write ResourceTemplate<false>"
                );
            }
            panic!(
                "ResourceTemplate<false> takes a template whose id is a literal, \
                 `Type:literal`; this template's id is a path placeholder: write \
                 ResourceTemplate<true>, and attach its gate through route_gate!"
            );
        }
        Self { template }
    }

    /// The template, as written.
    pub(crate) const fn as_str(&self) -> &'static str {
        self.template
    }
}

/// Whether the id of `template` is a path placeholder: the text after its
/// first `:` that is not half of a `::` opens with `{`. The const generic
/// argument `require_authz!` gives [`ResourceTemplate`]; whether the
/// template is a resource template at all is [`ResourceTemplate::checked`]'s
/// to say.
pub const fn has_path_placeholder(template: &str) -> bool {
    match type_id_separator(template) {
        Some(separator) => {
            let bytes = template.as_bytes();
            separator + 1 < bytes.len() && bytes[separator + 1] == b'{'
        }
        None => false,
    }
}

/// Why the id part of a template, `bytes[start..]`, is neither one whole
/// placeholder nor a literal, or `None` when it is one of them.
const fn id_fault(bytes: &[u8], start: usize) -> Option<&'static str> {
    let end = bytes.len();
    if start == end {
        return Some(template_fault!("has an empty id"));
    }
    let mut opens = 0;
    let mut closes = 0;
    let mut open = end;
    let mut close = end;
    let mut i = start;
    while i < end {
        if bytes[i] == b'{' {
            if i + 1 < end && bytes[i + 1] == b'$' {
                return Some(template_fault!(
                    "uses a session placeholder such as `{$tenant}` or `{$user}`"
                ));
            }
            if opens == 0 {
                open = i;
            }
            opens += 1;
        } else if bytes[i] == b'}' {
            if opens > 0 && close == end {
                close = i;
            }
            closes += 1;
        }
        i += 1;
    }
    if opens > 1 {
        return Some(template_fault!("has more than one placeholder in its id"));
    }
    if opens == 0 {
        if closes > 0 {
            return Some(template_fault!("has an unclosed, unopened or empty brace"));
        }
        return None;
    }
    if close == end || close == open + 1 {
        return Some(template_fault!("has an unclosed, unopened or empty brace"));
    }
    if open != start || close != end - 1 || closes > 1 {
        return Some(template_fault!("joins a text to its placeholder"));
    }
    if !is_identifier(bytes, open + 1, close) {
        return Some(template_fault!(
            "names a path parameter that is not an ASCII identifier"
        ));
    }
    None
}

/// Whether `bytes[start..end]` holds a brace.
const fn has_brace(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut i = start;
    while i < end {
        if bytes[i] == b'{' || bytes[i] == b'}' {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether `bytes[start..end]` is a Cedar name: identifiers joined by `::`,
/// none of them a word Cedar reserves.
const fn is_cedar_name(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut segment = start;
    let mut i = start;
    while i < end {
        if bytes[i] == b':' {
            let joined = i + 1 < end && bytes[i + 1] == b':';
            if !joined || !is_identifier(bytes, segment, i) || is_reserved(bytes, segment, i) {
                return false;
            }
            i += 2;
            segment = i;
            continue;
        }
        i += 1;
    }
    is_identifier(bytes, segment, end) && !is_reserved(bytes, segment, end)
}

/// Whether `bytes[start..end]` is an ASCII identifier: a letter or `_`, then
/// letters, digits and `_`.
const fn is_identifier(bytes: &[u8], start: usize, end: usize) -> bool {
    if start >= end || bytes[start].is_ascii_digit() {
        return false;
    }
    let mut i = start;
    while i < end {
        if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

/// The words Cedar refuses as a part of a name.
const CEDAR_RESERVED: [&str; 10] = [
    "true", "false", "if", "then", "else", "in", "is", "like", "has", "__cedar",
];

/// Whether `bytes[start..end]` is one of [`CEDAR_RESERVED`].
const fn is_reserved(bytes: &[u8], start: usize, end: usize) -> bool {
    let mut w = 0;
    while w < CEDAR_RESERVED.len() {
        let word = CEDAR_RESERVED[w].as_bytes();
        if word.len() == end - start {
            let mut i = 0;
            while i < word.len() && word[i] == bytes[start + i] {
                i += 1;
            }
            if i == word.len() {
                return true;
            }
        }
        w += 1;
    }
    false
}

/// Where the id of a resource comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TemplateId<'a> {
    /// `Type:literal`: the literal; no path parameter is read.
    Literal(&'a str),
    /// `Type:{name}`: the value of the path parameter `name`, taken whole.
    Parameter(&'a str),
}

/// The type and the id of a resource template that
/// [`resource_template_fault`] passes.
pub(super) fn split_template(template: &str) -> (&str, TemplateId<'_>) {
    let Some(separator) = type_id_separator(template) else {
        return (template, TemplateId::Literal(""));
    };
    let (resource_type, id) = (&template[..separator], &template[separator + 1..]);
    let id = match id.strip_prefix('{').and_then(|rest| rest.strip_suffix('}')) {
        Some(name) => TemplateId::Parameter(name),
        None => TemplateId::Literal(id),
    };
    (resource_type, id)
}
