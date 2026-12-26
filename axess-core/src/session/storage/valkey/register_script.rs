//! The script that registers a session of a user, and its answers.

/// Register a session in one server-side step, unless the user's sessions
/// were ended at or after the time it was admitted: the check and the write
/// are one step, so an ending lands before the registration, which then
/// finds its time, or after it, and removes the entry.
///
/// KEYS: `[registry, registered_at, forward, forward_order, ended_at]`, the
/// user's keys, which share a slot. ARGV: `[member, now_ms, cutoff_ms,
/// ttl_secs, admitted_ms, ended_member, pending]`. Members at or below
/// `cutoff_ms` go; the member is scored `now_ms` in `registry` and, unless it
/// is there already, in `registered_at`, negated when `pending` is `1`: the
/// login is under way ([`pending_place`](super::internal::pending_place)). A
/// pending member registered once more, not pending, is scored `now_ms`
/// there, and stands. A record kept under it goes; every key lives
/// `ttl_secs`. When the newest time in `registered_at` is `now_ms` or later
/// (a registration in the same millisecond, or one that read the time after
/// this one and was written before it), the member is scored a fraction of a
/// millisecond after that, so that the set keeps the order the registrations
/// were made in; whoever compares such a score with an ending leaves the
/// fraction and the sign out. Answers [`REGISTER_REGISTERED`], or
/// [`REGISTER_ENDED_SINCE`] with nothing written when `ended_member`'s
/// score in `ended_at` is a time at or after `admitted_ms`.
pub(super) const REGISTER_SCRIPT: &str = r#"
local ended = redis.call('ZSCORE', KEYS[5], ARGV[6])
if ended and tonumber(ARGV[5]) <= tonumber(ended) then
  return 'ended-since'
end
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[3])
redis.call('ZADD', KEYS[1], ARGV[2], ARGV[1])
local registered = tonumber(ARGV[2])
local newest = redis.call('ZRANGE', KEYS[2], -1, -1, 'WITHSCORES')[2]
if newest and tonumber(newest) >= registered then
  registered = tonumber(newest) + 0.0009765625
end
local place = redis.call('ZSCORE', KEYS[2], ARGV[1])
if place == false then
  if ARGV[7] == '1' then
    registered = -math.max(registered, 1)
  end
  redis.call('ZADD', KEYS[2], registered, ARGV[1])
elseif tonumber(place) < 0 and ARGV[7] ~= '1' then
  redis.call('ZADD', KEYS[2], registered, ARGV[1])
end
redis.call('HDEL', KEYS[3], ARGV[1])
redis.call('ZREM', KEYS[4], ARGV[1])
for i = 1, 4 do
  redis.call('EXPIRE', KEYS[i], ARGV[4])
end
return 'registered'
"#;

/// [`REGISTER_SCRIPT`]'s answer when the session was registered.
pub(super) const REGISTER_REGISTERED: &str = "registered";

/// [`REGISTER_SCRIPT`]'s answer when the user's sessions were ended at or
/// after the time the session was admitted: nothing was written.
pub(super) const REGISTER_ENDED_SINCE: &str = "ended-since";
