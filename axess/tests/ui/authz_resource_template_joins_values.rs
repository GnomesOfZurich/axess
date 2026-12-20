// A resource is `Type:{name}`, whose id is that one path parameter's value
// taken whole, or `Type:literal`. A template that would join values into an
// id, or take one from the session, does not compile, in `require_authz!`
// and in `ResourceTemplate::checked` alike: the tenant a resource belongs to
// is an attribute of its entity, which the entity provider loads from where
// the resource is stored.
use axess::authz::{AuthzGates, ResourceTemplate};
use axess::require_authz;

fn gates(gates: &AuthzGates) {
    let _ = require_authz!(gates, "View", "Doc:{$tenant}/{id}");
    let _ = require_authz!(gates, "View", "Doc:{$tenant}");
    let _ = require_authz!(gates, "View", "Doc:{$user}");
    let _ = require_authz!(gates, "View", "Doc:{a}/{b}");
    let _ = require_authz!(gates, "View", "Doc:{a}{b}");
    let _ = require_authz!(gates, "View", "Doc:d-{id}");
    let _ = require_authz!(gates, "View", "Doc:{id}.v2");
    let _ = require_authz!(gates, "View", "Doc:{id");
    let _ = require_authz!(gates, "View", "Doc:{}");
    let _ = require_authz!(gates, "View", "Doc:");
    let _ = require_authz!(gates, "View", "{t}:x");
    let _ = require_authz!(gates, "View", "Bad Type:x");
}

const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{$tenant}/{id}");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{$tenant}");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{$user}");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{a}/{b}");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{a}{b}");
const _: ResourceTemplate<false> = ResourceTemplate::checked("Doc:d-{id}");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{id}.v2");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{id");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{}");
const _: ResourceTemplate<false> = ResourceTemplate::checked("Doc:");
const _: ResourceTemplate<false> = ResourceTemplate::checked("{t}:x");
const _: ResourceTemplate<false> = ResourceTemplate::checked("Bad Type:x");

fn main() {}
