//! The commands the entity index needs, behind a seam a test can fake.
//!
//! [`ValkeyEntityCache::invalidate_resource`](super::ValkeyEntityCache::invalidate_resource)
//! empties an index SET while other pods may be adding to it, and a load
//! stores an entry while another pod may be emptying its index. The steps
//! each takes, and the order they run in, are what keep an entry from being
//! stored without an index, so the steps sit behind this trait: production
//! forwards to `fred`, and a test substitutes a keyspace that runs a hook
//! between two commands.

use std::time::Duration;

use fred::error::Error;
use fred::prelude::*;

/// Members read from an index SET per round.
const READ_BATCH: usize = 256;

/// Names one write looks at per index to take the lapsed ones out.
const LAPSED_BATCH: i64 = 256;

/// Name an entry in index SETs, and take out names whose entries are gone.
///
/// `KEYS` holds each index SET followed by its sorted set ([`lapse_key`]),
/// which scores a name by the time its entry's TTL ends. `ARGV` is the entry
/// key, its TTL in milliseconds and [`LAPSED_BATCH`].
///
/// The time is the server's, which also ends the TTLs. A name past its time
/// leaves the SET only if its entry is gone: an instance of 0.21.0 names an
/// entry in the SET alone, so a name it wrote again has an old time here and
/// a live entry, and gets the time that entry has left. Neither key's
/// expiry, nor a name's time, is ever moved nearer: two caches with
/// different TTLs share an index. The entries are read by names that are not
/// in `KEYS`; they lie in the slot of the index, as every key of the cache
/// does.
const NAME_SCRIPT: &str = r"
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local ttl = tonumber(ARGV[2])
for i = 1, #KEYS, 2 do
  local index, lapses = KEYS[i], KEYS[i + 1]
  local due = redis.call('ZRANGEBYSCORE', lapses, '-inf', now, 'LIMIT', 0, ARGV[3])
  for _, name in ipairs(due) do
    local left = redis.call('PTTL', name)
    if left == -2 then
      redis.call('SREM', index, name)
      redis.call('ZREM', lapses, name)
    else
      redis.call('ZADD', lapses, now + math.max(left, 1), name)
    end
  end
  redis.call('SADD', index, ARGV[1])
  redis.call('ZADD', lapses, 'GT', now + ttl, ARGV[1])
  for _, key in ipairs({index, lapses}) do
    if redis.call('PTTL', key) < ttl then
      redis.call('PEXPIRE', key, ARGV[2])
    end
  end
end
return #KEYS
";

/// The Valkey commands the entity index is maintained with.
pub(crate) trait IndexOps: Send + Sync {
    /// Up to `count` different members of the SET at `key`, all of them when
    /// it holds no more (`SRANDMEMBER`). An absent key gives an empty list.
    async fn read_members(&self, key: &str, count: usize) -> Result<Vec<String>, Error>;

    /// Take `members` out of the SET at `key` (`SREM`).
    async fn remove_members(&self, key: &str, members: Vec<String>) -> Result<(), Error>;

    /// Delete `keys` (`DEL`).
    async fn delete(&self, keys: Vec<String>) -> Result<(), Error>;

    /// Add `member` to the SET at each of `indexes`, let each SET live
    /// `ttl_ms` at least, and take members whose entries are gone out of it
    /// (one script, [`NAME_SCRIPT`]).
    async fn add_members(&self, indexes: &[String], member: &str, ttl_ms: i64)
    -> Result<(), Error>;

    /// Store `value` at `key` for `ttl_ms` (`SET` with `PX`).
    async fn set_entry(&self, key: &str, value: &str, ttl_ms: i64) -> Result<(), Error>;
}

impl IndexOps for Client {
    async fn read_members(&self, key: &str, count: usize) -> Result<Vec<String>, Error> {
        self.srandmember(key, Some(count)).await
    }

    async fn remove_members(&self, key: &str, members: Vec<String>) -> Result<(), Error> {
        self.srem(key, members).await
    }

    async fn delete(&self, keys: Vec<String>) -> Result<(), Error> {
        let _: () = self.del(keys).await?;
        Ok(())
    }

    async fn add_members(
        &self,
        indexes: &[String],
        member: &str,
        ttl_ms: i64,
    ) -> Result<(), Error> {
        if indexes.is_empty() {
            return Ok(());
        }
        let keys: Vec<String> = indexes
            .iter()
            .flat_map(|index| [index.clone(), lapse_key(index)])
            .collect();
        let args: Vec<Value> = vec![member.into(), ttl_ms.into(), LAPSED_BATCH.into()];
        let _: i64 = self.eval(NAME_SCRIPT, keys, args).await?;
        Ok(())
    }

    async fn set_entry(&self, key: &str, value: &str, ttl_ms: i64) -> Result<(), Error> {
        self.set(key, value, Some(Expiration::PX(ttl_ms)), None, false)
            .await
    }
}

/// A cache TTL as the milliseconds of a `PX` or `PEXPIRE` argument. Written
/// in milliseconds so a TTL under a second is not rounded to zero (which
/// Valkey refuses, silently disabling the cache); never less than 1 ms.
pub(crate) fn ttl_millis(ttl: Duration) -> i64 {
    ttl.as_millis().clamp(1, i64::MAX as u128) as i64
}

/// The key of the sorted set beside the index SET at `index`. The text of an
/// entity UID ends in a quote, so no index SET has a key of this form.
pub(crate) fn lapse_key(index: &str) -> String {
    format!("{index}:lapses")
}

/// Delete every entry the index SET at `index` names, and empty the SET.
///
/// A member leaves the SET only once its entry is deleted, so an error leaves
/// every entry that is still there named, and the caller's next invalidation
/// finds it. The SET is never deleted as a whole: deleting it after reading
/// it would also delete a member added in between, leaving that member's
/// entry cached with no index to find it by. The loop ends when a read
/// returns nothing.
///
/// The entries are deleted a second time after their members are taken out:
/// another pod may have stored one again in between, named by the member that
/// was then removed. Only when that second delete fails may such an entry stay
/// unindexed until its TTL ends.
pub(crate) async fn drain_index<O: IndexOps>(ops: &O, index: &str) -> Result<(), Error> {
    loop {
        let members = ops.read_members(index, READ_BATCH).await?;
        if members.is_empty() {
            return Ok(());
        }
        ops.delete(members.clone()).await?;
        ops.remove_members(index, members.clone()).await?;
        ops.delete(members).await?;
    }
}

/// Store the entry `value` at `entry_key` and name it in every index SET of
/// `indexes`, the entry living `ttl_ms` and each SET that long at least.
///
/// The index is written before the entry, so an entry whose index cannot be
/// written is not stored, and again after it: a [`drain_index`] on another
/// pod that runs between the two writes takes the member and deletes an entry
/// that is not there yet, and the entry written next would otherwise be
/// cached with no index naming it. The second write puts the member back,
/// so the next invalidation of that index finds the entry. When the second
/// write fails, the entry is deleted again before the error is returned,
/// since that drain may have run and nothing would then name the entry.
/// The index SETs of one entry share a slot, since every key of the cache
/// does wherever it stores at all, so one script names the entry in all of
/// them.
///
/// An error leaves the entry unstored or indexed. The one exception is an
/// error from that delete too, after the second write failed: the error
/// returned is then the delete's, and the entry may stay unindexed until its
/// TTL ends, as it would after any write a pod could not take back because
/// Valkey stopped answering it.
pub(crate) async fn store_indexed<O: IndexOps>(
    ops: &O,
    indexes: &[String],
    entry_key: &str,
    value: &str,
    ttl_ms: i64,
) -> Result<(), Error> {
    ops.add_members(indexes, entry_key, ttl_ms).await?;
    ops.set_entry(entry_key, value, ttl_ms).await?;
    if let Err(e) = ops.add_members(indexes, entry_key, ttl_ms).await {
        ops.delete(vec![entry_key.to_owned()]).await?;
        return Err(e);
    }
    Ok(())
}
