// The limiter's key is its constructor: the key enum, the layer and its
// service, the extensions a layer of the application's put on the request,
// the login injector and the login identifier's extension are gone, and the
// login key is axess's own.
use axess::KeyExtractor;
use axess::RateLimitLayer;
use axess::RateLimitLoginIdentifier;
use axess::RateLimitService;
use axess::RateLimitTenantId;
use axess::RateLimitUserId;
use axess::LoginKey;
use axess::inject_login_identifier;
use axess_core::middleware::ratelimit::KeyExtractor::UserId;

fn main() {}
