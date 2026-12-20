// `ResourceTemplate<PATH>` says in its type whether the gate reads a path
// parameter, and `checked`, its one constructor, holds the template to it:
// a placeholder under `false`, or a literal under `true`, does not compile.
// So do the two forms 0.20 checked: a placeholder in the type, and a second
// placeholder.
use axess::authz::ResourceTemplate;

const _: ResourceTemplate<false> = ResourceTemplate::checked("Doc:{id}");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:x");
const _: ResourceTemplate<true> = ResourceTemplate::checked("{kind}:{id}");
const _: ResourceTemplate<true> = ResourceTemplate::checked("Doc:{a}/{b}");

fn main() {}
