// The first argument of `require_authz!` is the gates handle: a string in
// its place, the namespace 0.20 took there, is no handle.
use axess::require_authz;

fn gate() {
    let _ = require_authz!("App", "View", "Doc:x");
}

fn main() {}
