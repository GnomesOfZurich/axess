//! The scripts that end one session of a user, or every one but one, and
//! their answers.
//!
//! Each says what it ended. That answer is kept under a key of the call
//! ([`UserKeys::with_answer`](super::internal::UserKeys::with_answer)), and
//! the same call sent again finds it there.
//!
//! A script that fails part-way keeps what it wrote, and its answer, the keys
//! whose watchers are to be told, is lost. So neither ends a session and then
//! fails: every command that is refused to the server's user is refused
//! before a session ends, and the write of the answer, the last step, may
//! fail alone (`pcall`): the same call sent again then answers by what the
//! registry still holds.

/// End every session of a user but one, in one server-side step, so that no
/// registration, move or ending falls between the look for the session to
/// keep and the last removal: a session registered before the script is
/// ended by it, and one admitted before it is refused after it.
///
/// KEYS: `[registry, registered_at, forward, forward_order, ended_at,
/// answer]`, the user's keys, which share a slot. ARGV: `[keep, cutoff_ms,
/// now_ms, ttl_secs, ended_member, answer_ttl_secs]`; a member is live by the rule of
/// [`Member::stands`](super::internal::Member::stands): its score in `registry` is above `cutoff_ms`, and it
/// was registered after the time in `ended_at`. In cases 1 and 2
/// `ended_member` is scored one millisecond before `now_ms` in `ended_at`,
/// unless a later time is there, for `ttl_secs`. Answers a list
/// whose first element says which case it is, and whose other elements are
/// the members removed from `registry`:
///
/// 1. `keep` is live: every other member of `registry` and of
///    `registered_at` is removed, and every record that does not lead to
///    `keep`, which is registered again at `now_ms`, pending if it was;
///    [`KEEP_ONE_HELD`] and
///    the removed members.
/// 2. `keep` is not live and the record kept under it leads to a live
///    member: the session was moved to another key by another request, so
///    every member is listed and the first four keys are deleted;
///    [`KEEP_ONE_MOVED`] and every member.
/// 3. Otherwise nothing is removed: [`KEEP_ONE_ABSENT`] alone.
///
/// The marker is what tells "held, and alone" from "not held": a client
/// reads an empty list and a nil alike as no value.
///
/// Before the first removal each command that writes runs once where it
/// changes nothing (`may_write`), so a user of the server that may not send one of them has
/// ended none. A command that only removes goes first: at its memory limit a
/// server lets a script write on once it has written.
pub(super) const KEEP_ONE_SCRIPT: &str = r#"
local before = redis.call('GET', KEYS[6])
if before then
  local ended = {}
  for part in string.gmatch(before, '%S+') do
    ended[#ended + 1] = part
  end
  return ended
end
local keep = ARGV[1]
local cutoff = tonumber(ARGV[2])
local last_end = redis.call('ZSCORE', KEYS[5], ARGV[5])
local function live(member)
  local score = redis.call('ZSCORE', KEYS[1], member)
  if score == false or tonumber(score) <= cutoff then
    return false
  end
  local registered = redis.call('ZSCORE', KEYS[2], member) or score
  return last_end == false or math.floor(math.abs(tonumber(registered))) > tonumber(last_end)
end
local function cut_off()
  redis.call('ZADD', KEYS[5], 'GT', tonumber(ARGV[3]) - 1, ARGV[5])
  redis.call('EXPIRE', KEYS[5], ARGV[4])
end
local function may_write()
  redis.call('DEL', KEYS[6])
  redis.call('ZREM', KEYS[1], '')
  redis.call('HDEL', KEYS[3], '')
  redis.call('ZADD', KEYS[5], 'XX', 0, '')
  redis.call('EXPIRE', KEYS[6], 1)
end
if live(keep) then
  may_write()
  local fields = redis.call('HGETALL', KEYS[3])
  local ended = {'held'}
  for _, member in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
    if member ~= keep then
      redis.call('ZREM', KEYS[1], member)
      ended[#ended + 1] = member
    end
  end
  for _, member in ipairs(redis.call('ZRANGE', KEYS[2], 0, -1)) do
    if member ~= keep then
      redis.call('ZREM', KEYS[2], member)
    end
  end
  for i = 1, #fields, 2 do
    if fields[i + 1] ~= keep then
      redis.call('HDEL', KEYS[3], fields[i])
      redis.call('ZREM', KEYS[4], fields[i])
    end
  end
  cut_off()
  local place = redis.call('ZSCORE', KEYS[2], keep)
  if place and tonumber(place) < 0 then
    redis.call('ZADD', KEYS[2], -tonumber(ARGV[3]), keep)
  else
    redis.call('ZADD', KEYS[2], 'GT', ARGV[3], keep)
  end
  redis.call('EXPIRE', KEYS[2], ARGV[4])
  if #ended > 1 then
    redis.pcall('SET', KEYS[6], table.concat(ended, ' '), 'EX', ARGV[6])
  end
  return ended
end
local target = redis.call('HGET', KEYS[3], keep)
if target and live(target) then
  may_write()
  local ended = {'moved'}
  for _, member in ipairs(redis.call('ZRANGE', KEYS[1], 0, -1)) do
    ended[#ended + 1] = member
  end
  redis.call('DEL', KEYS[1], KEYS[2], KEYS[3], KEYS[4])
  cut_off()
  redis.pcall('SET', KEYS[6], table.concat(ended, ' '), 'EX', ARGV[6])
  return ended
end
return {'absent'}
"#;

/// The first element of [`KEEP_ONE_SCRIPT`]'s reply when the session to keep
/// was held: the removed members follow it.
pub(super) const KEEP_ONE_HELD: &str = "held";

/// The first element of [`KEEP_ONE_SCRIPT`]'s reply when the session to keep
/// had been moved to another key: every member of the user follows it, all
/// of them removed.
pub(super) const KEEP_ONE_MOVED: &str = "moved";

/// The only element of [`KEEP_ONE_SCRIPT`]'s reply when the session to keep
/// was neither held nor moved: nothing was removed.
pub(super) const KEEP_ONE_ABSENT: &str = "absent";

/// End one session by a key it is under or was under before a move, in one
/// server-side step.
///
/// KEYS: `[registry, registered_at, forward, forward_order, ended_at,
/// answer]`. ARGV: `[key, cutoff_ms, ended_member, answer_ttl_secs]`; a member
/// is live by the rule of [`Member::stands`](super::internal::Member::stands).
/// The target is `key` when it is live, else the live target of the record
/// kept under `key`, else there is none. Everything under
/// `key` goes (its record, its member, its registration time), then the
/// target's member and registration time, then every record that led to
/// the target. The records are read before anything goes, and the record of
/// `key` goes before its member, so a user of the server that may not send one
/// of the commands has ended nothing. Answers the target, or the empty string
/// when there was none, so the caller knows which channel to tell besides
/// `key`'s own.
pub(super) const END_ONE_SCRIPT: &str = r#"
local before = redis.call('GET', KEYS[6])
if before then
  return before
end
local key = ARGV[1]
local cutoff = tonumber(ARGV[2])
local last_end = redis.call('ZSCORE', KEYS[5], ARGV[3])
local function live(member)
  local score = redis.call('ZSCORE', KEYS[1], member)
  if score == false or tonumber(score) <= cutoff then
    return false
  end
  local registered = redis.call('ZSCORE', KEYS[2], member) or score
  return last_end == false or math.floor(math.abs(tonumber(registered))) > tonumber(last_end)
end
local target = nil
if live(key) then
  target = key
else
  local moved_to = redis.call('HGET', KEYS[3], key)
  if moved_to and live(moved_to) then
    target = moved_to
  end
end
local fields = redis.call('HGETALL', KEYS[3])
redis.call('ZREM', KEYS[4], key)
redis.call('HDEL', KEYS[3], key)
redis.call('ZREM', KEYS[1], key)
redis.call('ZREM', KEYS[2], key)
if target == nil then
  return ''
end
if target ~= key then
  redis.call('ZREM', KEYS[1], target)
  redis.call('ZREM', KEYS[2], target)
end
for i = 1, #fields, 2 do
  if fields[i + 1] == target then
    redis.call('HDEL', KEYS[3], fields[i])
    redis.call('ZREM', KEYS[4], fields[i])
  end
end
redis.pcall('SET', KEYS[6], target, 'EX', ARGV[4])
return target
"#;
