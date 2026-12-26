# Migration guide

One page per release step, newest first. Read every step between the
version you run and the one you move to, in order.

Each page lists compile breaks first, by what the compiler reports; then
behaviour changes, which neither the compiler nor a failed read reports,
so read those closely; then changed defaults and additions. Each entry
names the symptom and the fix.

## Pages

| From | To | Page |
|---|---|---|
| 0.21.0 | 0.22.0 | [`0.21.0-to-0.22.0.md`](migrating/0.21.0-to-0.22.0.md) |
| 0.20.0 | 0.21.0 | [`0.20.0-to-0.21.0.md`](migrating/0.20.0-to-0.21.0.md) |
| 0.19.0 | 0.20.0 | [`0.19.0-to-0.20.0.md`](migrating/0.19.0-to-0.20.0.md) |
| 0.18.0 | 0.19.0 | [`0.18.0-to-0.19.0.md`](migrating/0.18.0-to-0.19.0.md) |
| 0.17.0 | 0.18.0 | [`0.17.0-to-0.18.0.md`](migrating/0.17.0-to-0.18.0.md) |
| 0.16.0 | 0.17.0 | [`0.16.0-to-0.17.0.md`](migrating/0.16.0-to-0.17.0.md) |
| 0.15.0 | 0.16.0 | [`0.15.0-to-0.16.0.md`](migrating/0.15.0-to-0.16.0.md) |
| 0.14.0 | 0.15.0 | [`0.14.0-to-0.15.0.md`](migrating/0.14.0-to-0.15.0.md) |
| 0.13.0 | 0.14.0 | [`0.13.0-to-0.14.0.md`](migrating/0.13.0-to-0.14.0.md) |
| 0.12.0 | 0.13.0 | [`0.12.0-to-0.13.0.md`](migrating/0.12.0-to-0.13.0.md) |
| 0.11.0 | 0.12.0 | [`0.11.0-to-0.12.0.md`](migrating/0.11.0-to-0.12.0.md) |
| 0.10.0 | 0.11.0 | [`0.10.0-to-0.11.0.md`](migrating/0.10.0-to-0.11.0.md) |
| 0.9.0 | 0.10.0 | [`0.9.0-to-0.10.0.md`](migrating/0.9.0-to-0.10.0.md) |
| 0.8.1 | 0.9.0 | [`0.8.1-to-0.9.0.md`](migrating/0.8.1-to-0.9.0.md) |
| 0.7.0 | 0.8.0 | [`0.7.0-to-0.8.0.md`](migrating/0.7.0-to-0.8.0.md) |
| 0.6.0 | 0.7.0 | [`0.6.0-to-0.7.0.md`](migrating/0.6.0-to-0.7.0.md) |
| 0.5.0 | 0.6.0 | [`0.5.0-to-0.6.0.md`](migrating/0.5.0-to-0.6.0.md) |
| 0.4.0 | 0.5.0 | [`0.4.0-to-0.5.0.md`](migrating/0.4.0-to-0.5.0.md) |
| 0.2.2 | 0.3.0 | [`0.2.2-to-0.3.0.md`](migrating/0.2.2-to-0.3.0.md) |
| 0.2.0 | 0.2.1 | [`0.2.0-to-0.2.1.md`](migrating/0.2.0-to-0.2.1.md) |
| 0.1.x | 0.2.0 | [`0.1.x-to-0.2.0.md`](migrating/0.1.x-to-0.2.0.md) |

## What has no entry

- **Bug fixes.** A fix stands even where an adopter built around the old
  behaviour. It is in the changelog; one large enough also gets an entry
  here.
- **Internal refactors** that keep the public API and re-exports.

A changed default does get an entry: it changes what a deployment that
never set the value sees. A deployment that sets the value keeps it.

## Further reading

- [Schema migration](../sessions/migration.md): how stored session data
  changes shape.
- [`CHANGELOG.md`](https://github.com/GnomesOfZurich/axess/blob/main/CHANGELOG.md):
  every change per release.
