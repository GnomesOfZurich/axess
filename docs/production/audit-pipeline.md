# Audit pipeline

The audit pipeline moves events from the authentication path to the
stores that compliance, incident response and operations read. It has two
streams (regulatory and analytics), three retention tiers (hot, archived,
deleted) and a few traits that adopters implement against their own
storage. [Audit events](audit-events.md) lists the events themselves.

## The two streams

Compliance auditors want completeness, immutability and clear provenance,
and accept slow queries. Security and operations teams want fast queries,
aggregation and enrichment (geo lookup, ASN, parsed user agent), and
accept some loss of fidelity. One store serves one of them badly, so the
same event goes to two streams:

- **Regulatory:** `AuthEvent` as [Audit events](audit-events.md)
  describes it: stable fields, no enrichment, the same in every
  deployment. It feeds a durable, immutable store, typically a database
  or log archive.
- **Analytics:** `RichAuthnEvent`, a wrapper around the `AuthEvent` with
  optional enrichment fields (device trust level, geo lookup, parsed user
  agent, ASN, tags). axess defines the shape, so consumers can be shared
  between adopters, but the deployment fills the fields. It feeds a
  columnar database (ClickHouse, DuckDB) or a streaming platform (Apache
  Iggy with rkyv).

```text
              the authentication operation
                           │
                           ▼  awaited, once
             IdentityAuthnLog::record_event         <- you implement this
                │                         │
                ▼                         ▼  AuditLogWithAnalytics (opt-in)
            hot store                 bounded queue
                │                         │
                ▼  AuditRetentionLoop     ▼  AnalyticsWorker
          AuditArchiver            AuthnAnalyticsSink   <- you implement this
          (cold tier)              (RichAuthnEvent)
                │                         │
                ▼                         ▼
          archive store            analytics store
```

axess ships the fan-out wrapper `AuditLogWithAnalytics`, the
`AnalyticsWorker` and the `AuditRetentionLoop`. The adopter implements
`IdentityAuthnLog`, `AuditRetentionSource` and `AuthnAnalyticsSink`, and an
`AuditArchiver` unless the filesystem one fits.

## Reliability, and who owns it

On the authentication path axess builds the `AuthEvent` and awaits one
call, `IdentityAuthnLog::record_event`. It does not buffer, queue or
retry that write. The analytics queue and the retention loop are opt-in
and run off that path.

**The write is on the hot path.** The login waits for `record_event`. A
sink that writes over a slow network link makes logins slow. To take the
latency off the request, buffer inside the implementation: return once
the event is durable somewhere trusted, and ship it onward in the
background. Whether losing an event is worse than a slow login is the
deployment's call.

**A failed write fails the login.** An error from `record_event` surfaces
as `AuthnError::Store` (`OAuthError::AuditStore` on OAuth paths), and the
authentication does not complete. An authentication that leaves no
evidence does not happen. The consequence: **logins fail while the audit
store does**. Write locally, ship onward in the background, and page on
`AuditMetrics::audit_store_outage`.

**To drop an event without failing the login, return
`AuditOutcome::Shed`.** Every failed login writes a row, including for
identifiers that do not exist, so an unauthenticated caller can drive
writes without bound; a full store would otherwise fail every login. A
shed event lets the flow continue and fires
`AuditMetrics::audit_event_shed`. The exceptions are a provider change
made through an `_as` method, which is undone, and an operator's attestation
of a client or hand-over of a pair, which is refused. A row about how such an
act went, written after the row that lets it go on, may be shed like any other:
the act stands, and only the metric counts it.

**Shed on a criterion independent of the identifier:** a global rate, a
queue depth, a disk watermark. Shedding by anything derived from the
identifier tried makes the drop observable per identifier, which is a
user-enumeration oracle.

`axess-events` has two wrappers for its generic `EventSink` (the sink for
`Event<P>`, not the regulatory or analytics sink): `LogAndSwallow` turns
a sink's errors into log lines, and `NoopEventSink` discards everything,
for tests. Neither can wrap the regulatory sink; the way to drop a
regulatory event is `AuditOutcome::Shed`, which is explicit and counted.
The analytics sink needs neither: its worker logs a failed dispatch and
drops the event.

### Sealed events

An event whose payload is sealed (`EventBody::Encrypted`) opens under the
associated data `envelope_aad_for` returns, the second tag. It binds
every envelope field a reader acts on, so an event whose status, actor or
time was rewritten at rest no longer opens. By default a reader tries
only this value.

Events sealed before 0.18.0 carry the first tag, which binds only id,
kind, tenant and subject, and do not open under the default.
`open_aads_for(event, first_tag, now)` lists the values to try under a
`FirstTag` policy:

- `Reject` (the default): the second tag alone;
- `Accept`: the first tag after it;
- `AcceptUntil(cutoff)`: the first tag while the reader's clock is before
  the cutoff. The cutoff is compared with the reader's clock, not the
  event's time, which the first tag does not authenticate. Both are a
  `std::time::SystemTime`.

Accepting the first tag means a status, actor or time rewritten at rest
still opens, so it is a named opt-in.

axess holds neither the key nor the store. The process that holds the key
moves old events to the second tag in a one-time pass: open each
encrypted event with the values `open_aads_for(event, FirstTag::Accept,
now)` lists. Leave one that opens under the first value (the second
tag). Seal one that opens only under the second value (the first tag)
again under `envelope_aad_for(event)` with a fresh nonce, and write it
back. The re-seal binds the fields as stored at that moment; it cannot
prove they are the originals, only stop later changes going unnoticed.
After the pass, or once old events are past retention, run readers under
the default. The [0.19.0 to 0.20.0 migration
page](migrating/0.19.0-to-0.20.0.md) has the loop.

## The two sinks

### The IdentityAuthnLog sink

The regulatory sink is the `IdentityAuthnLog` implementation the
application already provides for the lockout policy (see [Identity store
implementation](../identity/store.md)), so the pipeline adds no second
database. A typical backend is a Postgres or MySQL table with
append-only writes and an index on `(tenant_id, user_id, event_time)`
for `AuditQuery::query_events`, which always scopes to a tenant and can
narrow by user and time range. The lockout reads the failure counter
(`failed_attempts`), not this table.

### The AuthnAnalyticsSink

The optional stream for SIEM and analytics consumers:

```rust
# use axess::authn::RichAuthnEvent;
pub trait AuthnAnalyticsSink: Send + Sync + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    fn record_rich(
        &self,
        event: RichAuthnEvent,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// A stable name for this sink, used in log lines and metrics.
    fn name(&self) -> &'static str;
}
# axess_check_book::same_analytics_sink!(AuthnAnalyticsSink);
```

The sink never runs on the authentication path. Once the regulatory
write has succeeded, `AuditLogWithAnalytics` puts the event on a bounded
queue (10,000 events by default; `with_capacity` changes it). A worker
drains the queue into the sink one event at a time, in order.

- A full queue sheds the analytics copy and counts it, logging the total at
  the first drop and each time it doubles. `dropped_events()` reads the
  count. The regulatory record is never shed.
- A failed dispatch is logged and dropped; a sink that needs retries
  implements them.
- Start the worker with `AnalyticsWorker::spawn` and keep the handle.
  `flush()` waits for the queue to empty. `shutdown()` ends the worker once
  it has sent what is still queued; the analytics copy of a later event is
  dropped and counted. A worker also ends when the log is dropped, which the
  service that owns it does with its last clone.
- The service owns the log. Reach the three calls through
  `authn.identity_store()`, for a metrics endpoint or at shutdown.

The only analytics sink axess ships is `NoopAuthnAnalyticsSink`, which
discards every event.

A sink that hands the events to the log collector on the same host, and the
service that feeds it:

```rust
use axess::authn::{
    AuditLogWithAnalytics, AuthEvent, AuthnAnalyticsSink, AuthnService, RichAuthnEvent,
};
use tokio::{io::AsyncWriteExt, net::TcpStream, sync::Mutex};
# use axess::{authn::{AuditContext, RequestAudit}, testing::test_session};
# use axess_check_book::setup::factors::{Acme, PASSWORD};
# use tokio::{io::AsyncReadExt, net::TcpListener};

/// Writes each event as a line of JSON to the collector (Vector, Fluent
/// Bit), which ships it to the analytics store. In yours, connect again
/// after an error.
struct CollectorSink(Mutex<TcpStream>);

impl AuthnAnalyticsSink for CollectorSink {
    type Error = std::io::Error;

    async fn record_rich(&self, event: RichAuthnEvent) -> Result<(), Self::Error> {
        let mut line = serde_json::to_vec(&event)?;
        line.push(b'\n');
        self.0.lock().await.write_all(&line).await
    }

    fn name(&self) -> &'static str {
        "collector"
    }
}

/// Adds what the deployment knows about an event.
async fn enrich(event: AuthEvent) -> RichAuthnEvent {
    RichAuthnEvent::from_event(event).with_tag("region", "north")
}

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let listener = TcpListener::bind("127.0.0.1:0").await?;
# let collector_address = listener.local_addr()?;
# let store = Acme::new().await?.store;
let sink = CollectorSink(Mutex::new(TcpStream::connect(collector_address).await?));
let (identity, worker) = AuditLogWithAnalytics::new(store.clone(), sink, enrich);
let drain = worker.spawn();
let authn = AuthnService::builder(identity, store).build();

// Serve with `authn`.
# let session = test_session();
# let request = authn.with_audit_context(RequestAudit::for_test(AuditContext::default()));
# request.login_with_password("alice", "acme", PASSWORD, &session).await?;
# drop(request);

// For `/metrics`: events that never reached the worker.
let dropped = authn.identity_store().dropped_events();
# assert_eq!(dropped, 0);

// At the end the worker sends what is still queued and finishes.
authn.identity_store().shutdown().await;
drain.await?;
# drop(authn); // the sink's connection closes with the log that holds it
# let mut collected = String::new();
# listener.accept().await?.0.read_to_string(&mut collected).await?;
# assert!(collected.lines().count() > 0);
# assert!(collected.lines().all(|line| line.contains(r#"["region","north"]"#)), "{collected}");
# Ok(())
# }
```

`RichAuthnEvent` serialises with serde. For a streaming platform such as
Apache Iggy or Kafka, the `rkyv` feature of `axess` derives `rkyv::Archive`,
`rkyv::Serialize` and `rkyv::Deserialize` for it. rkyv is more compact and
faster than JSON, and zero-copy to read. Beside `rkyv` 0.8 as a dependency of
your own, the sink sends:

```rust
use axess::authn::RichAuthnEvent;
use rkyv::{rancor::Error, util::AlignedVec};

fn archived(event: &RichAuthnEvent) -> Result<AlignedVec, Error> {
    rkyv::to_bytes(event)
}
# use axess::authn::{AuthEventBuilder, AuthEventType};
# fn main() -> Result<(), Error> {
# let event = AuthEventBuilder::success(AuthEventType::LoginAttempt);
# let event = event.build_at(axess::testing::MockClock::reference_time());
# let sent = RichAuthnEvent::from_event(event).with_tag("region", "north");
# let read: RichAuthnEvent = rkyv::from_bytes(&archived(&sent)?)?;
# assert_eq!(read.tags, sent.tags);
# Ok(())
# }
```

A ClickHouse sink batches instead: it collects events in memory up to a
size or time threshold, then issues one bulk insert.

## Retention and archival

The regulatory stream grows without bound unless the deployment manages
retention. Retention has three tiers:

- **Hot:** the live `auth_events` table of the example schema, or
  wherever the regulatory sink writes. Events stay while operationally
  useful: `AuditQuery::query_events`, recent-event dashboards, the
  incident-response window. 7 to 90 days; 30 suits most deployments.
- **Archived:** a cheaper, slower store for the compliance retention
  period. The data is the same; reads are full scans over a date range,
  in minutes rather than milliseconds. The regime sets the period:
  PCI-DSS one year, HIPAA six years, banking regulation commonly seven.
- **Deleted:** after the archive period, the events are removed. Record
  each deletion durably, with the date range and count: axess has no
  event for it, and an unrecorded expiry looks like a gap. An indefinite
  archive is a defensible choice for low volumes.

### AuditArchiver

The transition from hot to archived runs through the
`AuditArchiver` trait:

```rust
# use axess::authn::{ArchiveBatchId, AuthEvent};
pub trait AuditArchiver: Send + Sync + 'static {
    type Error: std::error::Error + Send + Sync + 'static;

    fn archive_batch(
        &self,
        batch: &ArchiveBatchId,
        events: &[AuthEvent],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// A stable name for this archiver, used in log lines and metrics.
    fn name(&self) -> &'static str;
}
# axess_check_book::same_archiver!(AuditArchiver);
```

`archive_batch` takes the events by slice and returns the
implementation's own `Self::Error`.

The `batch` id is derived from the source ids of every event in the
batch, in any order. A batch the loop re-sends after a failed
`mark_archived` carries the same id; two batches that differ in any row
do not. An archiver that records applied ids can skip a repeat, as
`FilesystemAuditArchiver` does in a `.batches` file beside each day
file. The `EventId` type must be `Display`, since the loop renders event
ids to derive the batch id.

There is no purge verb, and axess never deletes from the archive. The
archive store owns its expiry: an S3 lifecycle rule, a partition drop, a
bucket retention setting, or a job inside the archiver.

`AuditRetentionLoop<S, A>` drives the transitions on a schedule. `S` is
the `AuditRetentionSource` that reads and purges the hot table, `A` the
archiver, here the [filesystem archive](#filesystem-archive):

```rust
use axess::authn::{AuditRetentionLoop, AuditRetentionPolicy, FilesystemAuditArchiver};
use std::time::Duration;
# use axess::SignedDuration;
# use axess_check_book::setup::production::HotTable;
# use std::sync::Arc;

# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let table = HotTable::with_ages(&[31, 29]);
# let (retention_source, clock) = (table.clone(), table.clock.clone());
# let directory = tempfile::tempdir()?;
# let my_archiver = FilesystemAuditArchiver::new(directory.path());
let retention_policy = AuditRetentionPolicy {
    archive_after: Duration::from_secs(30 * 86400),   // 30 days; default is 90
    purge_hot_after_archive: Duration::from_secs(7 * 86400),
};

let retention = AuditRetentionLoop::new(retention_source, my_archiver, retention_policy)
    .with_tick_interval(Duration::from_secs(3600))  // the default
    .with_batch_size(10_000)                        // the default
    .with_archive_timeout(Duration::from_secs(300)); // the default
# let retention = retention.with_clock(Arc::new(clock.clone()));
# let first = retention.tick().await?;
# assert_eq!((first.archived, first.purged), (1, 0), "the row of 31 days is archived");
# assert_eq!(table.ids(), [0, 1], "and stays in the hot table for now");
# clock.advance(SignedDuration::days(8));
let loop_handle = retention.spawn();                // JoinHandle<()>
# assert!(table.comes_to_hold(&[1]).await, "eight days on it is purged, its archive is not");
# loop_handle.abort();
# assert!(directory.path().read_dir()?.count() > 0);
# Ok(())
# }
```

**Schedule.** The loop wakes at start and then once per `tick_interval`
(hourly by default). On each wake it ticks back to back while a tick
comes back full, at most 100 ticks (`drain`), so a backlog clears without
waiting an interval per batch. After a drain it rests a full interval,
so an overrun is not followed by catch-up drains. Cutoffs come from the
injected clock; pacing from the Tokio timer.

**A tick** archives up to `batch_size` events that have aged past
`archive_after`, then purges the hot rows archived more than
`purge_hot_after_archive` ago. The purge runs whether or not the archive
step succeeded, so a sink that is down never keeps archived rows on the
hot table. When the archiver refuses a batch, the tick offers its rows
one at a time, marks those taken as archived and returns the first
refusal as its error.

**A call on the archiver** may take five minutes
(`with_archive_timeout`). One that has not answered by then is dropped
and counts as a refusal, and so does one that panics, so neither stops
the purge or the loop. The archiver may still store what it was given:
the rows come again under the same batch id.

**A row the archiver keeps refusing** is set aside, so it cannot hold up
the rows behind it: at once when the archiver took another row in the
same tick, otherwise after three refusals in as many ticks. It is left
out of the selection for an hour, then offered again, and twice as long
each time it is refused again, up to a week. After an outage of the
archiver the oldest rows can therefore wait about as long again as the
outage lasted. The record is in memory, so a restart offers every row
afresh.

**Control.** `spawn` returns a `JoinHandle`; dropping it leaves the loop
running, so call `abort` on it to stop retention. `tick` and `drain` are
public, for a deployment that drives retention from its own scheduler
and reads each `RetentionTickReport`.

**Defaults.** 90 days hot, then seven days before the archived hot row is
purged. The archive grows until its own expiry removes something.
Leaving the archive without an expiry suits most adopters: regulators
penalise early deletion more than they reward storage savings. Tune the
archive's expiry to the regime.

### Filesystem archive

The `audit-archive-fs` feature (of `axess`, which forwards it to
`axess-core`) ships `axess::authn::FilesystemAuditArchiver`, a reference
implementation that writes archived events to a day-partitioned JSONL
directory:

```text
/var/lib/axess/audit/
    .archive.lock
    YYYY/MM/DD/audit-YYYY-MM-DD.jsonl
    YYYY/MM/DD/audit-YYYY-MM-DD.jsonl.batches
    ...
```

- Each file is append-only newline-delimited JSON, readable with `grep`,
  `jq` and `awk`, and easy to move into object storage.
- Each batch is fsynced together with the directories it created, so a
  crash after a batch is acknowledged cannot lose a day file.
- Files and directories are created with the permissions the process's umask
  leaves, so set the umask, or the mode of the root, to keep other accounts
  of the host out of the archive.
- A file a crash left ending in a partial line is cut back to its last
  newline before the next batch is appended.
- Writers on one root hold an exclusive lock on `.archive.lock` for the
  whole batch (duplicate check, writes, rollback and fsync), so two
  archivers or processes on one directory cannot race or undo each
  other's batches, and a call that times out cannot release the lock
  while its writes still run. Give each archiver its own root unless the
  sharing is intended.

Larger deployments typically use S3 with object lock, GCS with retention
policies, or a dedicated audit-log service, behind the same trait.

## Backpressure and tenant isolation

axess puts no buffer in front of the regulatory write, so any buffer and
its backpressure policy are the deployment's. axess never stops
authenticating because audit is behind: its one queue, the analytics
queue of `AuditLogWithAnalytics`, drops the analytics copy when full,
never the record.

`AuthEvent` carries `tenant_id`, so a sink can route per tenant: its own
buffer, retention and destination. That gives a per-tenant audit service
level and keeps one tenant's spike off another's stream, at the cost of
configuration per tenant. Start with one shared sink; route per tenant
when a contract names a number.

## Further reading

- [Audit events](audit-events.md): what flows through the pipeline.
- [Identity store implementation](../identity/store.md): the regulatory
  sink, `IdentityAuthnLog`.
- [Multi-tenancy](../identity/tenancy.md): per-tenant configuration.
- [Security posture](security-posture.md): GDPR and the PII fields to
  scrub before archiving.
