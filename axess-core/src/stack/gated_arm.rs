//! What `route_gate!` expands to: each arm a method router with its gates
//! applied, and one call that checks every arm's placeholder against the
//! route's path and routes the arms there.
//!
//! Not part of the stable public API: the macro is. The items are public
//! because a declarative macro expands in the adopter's crate, so each one
//! checks for itself what the macro checks at compile time.

use axum::Router;
use axum::routing::MethodRouter;

use super::gate::{IntoGate, RouterWide, layer_of};
use super::{EdgeProfile, Level, PathGate, Stacked, sealed};

/// One arm of `route_gate!`: a method router, with the gates of the arm
/// applied, and the resource template of its authorization gate. Opaque:
/// [`route_gated`] alone reads it, and routes it on the path it checked.
pub struct GatedArm<S> {
    router: MethodRouter<S>,
    template: Option<&'static str>,
}

impl<S> std::fmt::Debug for GatedArm<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatedArm")
            .field("template", &self.template)
            .finish_non_exhaustive()
    }
}

impl<S> GatedArm<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// An arm with no authorization gate: the method router as it is.
    pub fn ungated(router: MethodRouter<S>) -> Self {
        Self {
            router,
            template: None,
        }
    }
}

impl<L, A, E> GatedArm<Stacked<L, A, E>>
where
    L: Level,
    A: Clone + Send + Sync + 'static,
    E: EdgeProfile,
{
    /// The arm of `router` behind `gate`, an authorization gate whose
    /// resource id is a path placeholder, around every method and the 405
    /// fallback, as `.gate(..)` on a method router applies a gate. The arm
    /// keeps the gate's template, which [`route_gated`] checks against the
    /// route's path.
    ///
    /// Of the arms [`route_gated`] merges, only the last one's 405 fallback
    /// is kept, so a method no arm routes meets the gates of the last arm.
    pub fn new<G, M: 'static>(router: MethodRouter<Stacked<L, A, E>>, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + PathGate,
    {
        let template = gate.path_template(sealed::Token(()));
        Self {
            router: router.layer(layer_of::<G, L, E, M>(gate)),
            template: Some(template),
        }
    }

    /// The arm behind `gate` as well, outside the gates applied before it.
    #[must_use]
    pub fn outer<G, M: 'static>(self, gate: G) -> Self
    where
        G: IntoGate<L, E, M> + RouterWide,
    {
        Self {
            router: self.router.layer(layer_of::<G, L, E, M>(gate)),
            template: self.template,
        }
    }
}

/// `router` with the arms routed on `path`: their method routers merged,
/// and routed with `Router::route`.
///
/// Each arm's gates wrap its methods. A merge keeps one 405 fallback, the
/// later one, so a request whose method no arm routes is answered by the
/// last arm's fallback, inside that arm's gates: its authorization gate
/// decides first, and a 405 follows only where it admits. When the last
/// arm is ungated, such a request meets no gate of the arms and is answered
/// 405, as a route with no gate is. No handler runs for it either way.
///
/// # Panics
///
/// When an arm's resource template names a path placeholder `path` does not
/// have, where the router is built, before any request; `route_gate!`
/// makes the same mismatch a compile error. And as `Router::route` and
/// `MethodRouter::merge` do: when two arms route one method, or `path` is
/// routed already.
pub fn route_gated<S, const N: usize>(
    router: Router<S>,
    path: &str,
    arms: [GatedArm<S>; N],
) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let mut merged: Option<MethodRouter<S>> = None;
    for arm in arms {
        if let Some(template) = arm.template
            && placeholder_fault(path, template).is_some()
        {
            panic!(
                "route_gate!: the resource template `{template}` names a path placeholder \
                 that the route `{path}` does not have, so its gate would refuse every request"
            );
        }
        merged = Some(match merged {
            Some(routed) => routed.merge(arm.router),
            None => arm.router,
        });
    }
    match merged {
        Some(routed) => router.route(path, routed),
        None => router,
    }
}

/// `route_gate!`'s check of an arm, in a `const`: the path placeholder of
/// `template`, when it has one, is a parameter of the route `path`
/// (`{name}`, or `{*name}`).
///
/// # Panics
///
/// When it is not: in a `const`, a compile error.
pub const fn assert_placeholders_in_path(path: &str, template: &str) {
    if let Some(fault) = placeholder_fault(path, template) {
        panic!("{}", fault);
    }
}

/// Why the path placeholder of `template` is not a parameter of `path`, or
/// `None` when it is, or when `template` has none.
const fn placeholder_fault(path: &str, template: &str) -> Option<&'static str> {
    let template = template.as_bytes();
    let Some((start, end)) = placeholder(template) else {
        return None;
    };
    if holds_parameter(path.as_bytes(), template, start, end) {
        None
    } else {
        Some(
            "route_gate!: the resource template's path placeholder is not a parameter of the \
             route's path, so its gate would refuse every request: name the placeholder as the \
             route names its parameter",
        )
    }
}

/// The bounds of the name inside the first `{..}` of `template`: the path
/// placeholder of a template `ResourceTemplate::checked` passed, whose type
/// holds no brace.
const fn placeholder(template: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < template.len() {
        if template[i] == b'{' {
            let mut close = i + 1;
            while close < template.len() {
                if template[close] == b'}' {
                    return Some((i + 1, close));
                }
                close += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

/// Whether `path` holds the parameter `{name}` or `{*name}`, `name` being
/// `template[start..end]`.
///
/// The path is read as the router reads it, left to right: `{{` and `}}`
/// are a literal brace each, never the edge of a parameter, so the route
/// `/files/{{id}}` has no parameter at all; and a parameter runs from its
/// `{` to the first `}` that is not so paired, so only a whole parameter's
/// name is compared, never text inside another's.
const fn holds_parameter(path: &[u8], template: &[u8], start: usize, end: usize) -> bool {
    let mut i = 0;
    while i < path.len() {
        if is_escaped_brace(path, i) {
            i += 2;
            continue;
        }
        if path[i] != b'{' {
            i += 1;
            continue;
        }
        let Some(close) = parameter_end(path, i + 1) else {
            return false;
        };
        let mut name = i + 1;
        if name < close && path[name] == b'*' {
            name += 1;
        }
        if same_bytes(path, name, close, template, start, end) {
            return true;
        }
        i = close + 1;
    }
    false
}

/// Whether `path[i]` opens a `{{` or a `}}`: a literal brace.
const fn is_escaped_brace(path: &[u8], i: usize) -> bool {
    (path[i] == b'{' || path[i] == b'}') && i + 1 < path.len() && path[i + 1] == path[i]
}

/// The index of the `}` that closes a parameter whose name starts at
/// `from`: the first `}` not paired as `}}`, a pair of either brace being a
/// literal one inside the name. `None` when the parameter is never closed.
const fn parameter_end(path: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i < path.len() {
        if is_escaped_brace(path, i) {
            i += 2;
            continue;
        }
        if path[i] == b'}' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Whether `path[at..until]` is `template[start..end]`, byte for byte.
const fn same_bytes(
    path: &[u8],
    at: usize,
    until: usize,
    template: &[u8],
    start: usize,
    end: usize,
) -> bool {
    if until - at != end - start {
        return false;
    }
    let mut i = 0;
    while i < end - start {
        if path[at + i] != template[start + i] {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests;
