# Metrics and traces in C

What is measured, and the names a metrics backend should use, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

C has no OpenTelemetry adapter: the library gives the events, and the
program hands them to the metrics library it uses (the OpenTelemetry C++
SDK, Prometheus' client, its own counters).

## The events

The trace function ([diagnostics](diagnostics.md#tracing-every-exchange))
is told, besides the exchanges:

- `KMIP_EVENT_CALL`, once per call when it ends: `operation` (`Create`,
  `Get`, `Batch`), `duration_us` (the whole call, retries and waits
  included), `error_kind` (a `KMIP_STATUS_*`, 0 if it succeeded) and
  `result_reason` (the server's *Result Reason* as text, or null);
- `KMIP_EVENT_POOL_WAITED`, when a call waited for a connection of a pool
  that had all of them in use: `duration_us` is how long.

The texts live only during the call of the trace function: a program that
keeps one as a label copies it. The function is called by every thread
that uses a client of the pool, perhaps at once: what it counts is guarded
by a lock.

## The connections of a pool

`kmip_pool_in_use(pool)` says how many connections the pool has lent and
not had back, `kmip_pool_idle(pool)` how many are open and unused, and
`kmip_pool_size(pool)` the most it opens. `kmip_async_pool_in_use`,
`kmip_async_pool_idle` and `kmip_async_pool_size` are the same for an
asynchronous pool. A program reads them when its metrics are collected.

## Example

[`telemetry.c`](../../crates/kmipkit-ffi/examples/telemetry.c) counts the
calls, the failures and the time from the events of a pool, and prints the
connections in use:

<!-- c-example: crates/kmipkit-ffi/examples/telemetry.c -->
```c
```

Each call is a line such as `Get took 812 us, failed (status 7, Item Not
Found)`; the numbers depend on the server.
