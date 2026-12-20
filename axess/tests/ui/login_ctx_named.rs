// The state a login handler's extractors run under is axess's own: only
// `limit_logins` makes one.
use axess::LoginCtx;
use axess_core::middleware::ratelimit::LoginCtx as Ctx;

fn main() {}
