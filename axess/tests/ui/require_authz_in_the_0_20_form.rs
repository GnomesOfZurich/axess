// `require_authz!` takes the gates handle first: a gate holds what it
// decides with and reads none of it from the request. The form 0.20 took,
// the namespace first and the validator last, built a gate that found what
// it decided with in the request, and answered 500 without it; it does not
// match.
use axess::authn::SessionValidator;
use axess::require_authz;

fn gate(v: &SessionValidator) {
    let _ = require_authz!("App", "View", "Doc:x", validator = v.clone());
}

fn main() {}
