//! The Lua scripts of the Valkey `sid` store and replay log: one per
//! operation, so a mapping, its session record and its indexes change
//! together. See the [parent module](super) for the keys they address.

pub(super) const INSERT: &str = r#"
local old = redis.call('GET', KEYS[1])
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
redis.call('SADD', KEYS[2], KEYS[1])
redis.call('EXPIRE', KEYS[2], ARGV[2])
if old then
  local o = cjson.decode(old)
  if o.s ~= ARGV[3] then
    redis.call('SREM', ARGV[4] .. o.s .. ':sids', KEYS[1])
    redis.call('ZADD', KEYS[3], ARGV[5], o.s)
    redis.call('HSET', KEYS[4], o.s, cjson.encode({i = ARGV[6], u = o.u}))
    redis.call('EXPIRE', KEYS[3], ARGV[7])
    redis.call('EXPIRE', KEYS[4], ARGV[7])
  end
  return old
end
return false
"#;

pub(super) const RESTORE: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return 'taken' end
if redis.call('EXISTS', KEYS[2]) == 0 then return 'gone' end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[2])
redis.call('SADD', KEYS[3], KEYS[1])
redis.call('EXPIRE', KEYS[3], ARGV[2])
redis.call('ZREM', KEYS[4], ARGV[3])
redis.call('HDEL', KEYS[5], ARGV[3])
return 'restored'
"#;

pub(super) const OWED_BEFORE: &str = r#"
local out = {}
local owed = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', '(' .. ARGV[1], 'LIMIT', 0, ARGV[2])
for _, s in ipairs(owed) do
  local who = redis.call('HGET', KEYS[2], s)
  if who then
    out[#out + 1] = s
    out[#out + 1] = who
  else
    redis.call('ZREM', KEYS[1], s)
  end
end
return out
"#;

pub(super) const SETTLE_OWED: &str = r#"
local n = redis.call('ZREM', KEYS[1], ARGV[1])
redis.call('HDEL', KEYS[2], ARGV[1])
return n
"#;

pub(super) const REMOVE_IF: &str = r#"
local cur = redis.call('GET', KEYS[1])
if not cur then return false end
local rec = cjson.decode(cur)
if rec.s ~= ARGV[1] then return false end
redis.call('DEL', KEYS[1])
redis.call('SREM', ARGV[2] .. rec.s .. ':sids', KEYS[1])
return cur
"#;

pub(super) const REGISTER: &str = r#"
local old = redis.call('GET', KEYS[1])
if old then
  local o = cjson.decode(old)
  if o.k ~= KEYS[2] then redis.call('HDEL', o.k, ARGV[3]) end
end
redis.call('SET', KEYS[1], ARGV[1], 'EX', ARGV[4])
redis.call('HSET', KEYS[2], ARGV[3], ARGV[2])
redis.call('EXPIRE', KEYS[2], ARGV[4])
return 1
"#;

pub(super) const FORGET: &str = r#"
local cur = redis.call('GET', KEYS[1])
if not cur then return 0 end
local r = cjson.decode(cur)
if r.i ~= ARGV[1] or r.u ~= ARGV[2] then return 0 end
redis.call('HDEL', r.k, ARGV[3])
redis.call('DEL', KEYS[1])
return 1
"#;

pub(super) const REMOVE_SESSION: &str = r#"
local n = 0
for _, ek in ipairs(redis.call('SMEMBERS', KEYS[2])) do
  local cur = redis.call('GET', ek)
  if cur and cjson.decode(cur).s == ARGV[1] then
    redis.call('DEL', ek)
    n = n + 1
  end
end
redis.call('DEL', KEYS[2])
local cur = redis.call('GET', KEYS[1])
if cur then
  local r = cjson.decode(cur)
  redis.call('HDEL', r.k, ARGV[1])
  redis.call('DEL', KEYS[1])
end
return n
"#;

pub(super) const RECORD_JTI: &str = r#"
local cur = redis.call('GET', KEYS[1])
if not cur then
  redis.call('SET', KEYS[1], 'f', 'EX', ARGV[1])
  return 'new'
end
if cur == 'f' then return 'inflight' end
return 'replay'
"#;
