# axess-events

[![Version](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/version.svg)](https://crates.io/crates/axess-events)
[![Status](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/status.svg)](https://github.com/GnomesOfZurich/axess)
[![License](https://raw.githubusercontent.com/GnomesOfZurich/axess/main/.github/badges/license.svg)](https://github.com/GnomesOfZurich/axess#licence)

[crates.io](https://crates.io/crates/axess-events) · [docs.rs](https://docs.rs/axess-events) · [Book](https://gnomesofzurich.github.io/axess/) · [GitHub](https://github.com/GnomesOfZurich/axess)

A typed event envelope, published with [Axess](https://github.com/GnomesOfZurich/axess) for an application's own domain events.

`Event<P>` carries the common fields (id, time, tenant, kind, subject, actor, trace context, status) and a payload `P` each domain defines, in the clear or encrypted. `EventSink<P>` is the producer's trait; `NoopEventSink` discards events and `LogAndSwallow` logs a sink's errors instead of returning them.

With the `rkyv` feature the envelope is [rkyv](https://crates.io/crates/rkyv)-serialisable, for zero-copy reads from streams (Apache Iggy, Kafka) and column stores (ClickHouse, DuckDB, Snowflake); `serde` is the default.

## Usage

No other axess crate depends on it. [`docs/production/audit-pipeline.md`](https://github.com/GnomesOfZurich/axess/blob/main/docs/production/audit-pipeline.md) shows it beside axess's own audit and analytics sinks.

## Licence

Dual-licensed under [MIT](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-MIT) and [Apache-2.0](https://github.com/GnomesOfZurich/axess/blob/main/LICENSE-APACHE).
