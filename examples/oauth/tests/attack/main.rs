//! How to attack your own application: two tenants, two requests of one
//! browser at once, a session that is full, and a store or registry that
//! fails in the middle of a request.
//!
//! Each test states a rule and checks it in every run of a list that is the
//! same each time: `every_order` runs two requests in every order of their
//! session store calls, `every_fault` fails each store and registry call in
//! turn. A test that could pass with nothing left to test has a control. Copy
//! `world.rs`, put your own handlers in it, and keep the rules.

mod every_call_fails;
mod full_session;
mod two_at_once;
mod world;
