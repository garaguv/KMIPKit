# Metrics and traces in C++

What is measured, and the names a metrics backend should use, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

C++ has no OpenTelemetry adapter: the library gives the events, and the
program hands them to the metrics library it uses (the OpenTelemetry C++
SDK, a Prometheus client, its own counters), with the names of that page.

## The events

The trace (`ClientOptions::trace`, [diagnostics](diagnostics.md)) is
given, besides the exchanges:

- `EventKind::Call`, once per call when it ends: `operation` (`Create`,
  `Get`, `Batch`), `duration` (the whole call, retries and waits
  included), `error_kind` (`ErrorKind::Ok` if it succeeded) and
  `result_reason` (the server's *Result Reason*, or empty);
- `EventKind::PoolWaited`, when a call waited for a connection of a pool
  that had all of them in use: `duration` is how long.

The clients of a pool call the trace from several threads, perhaps at once:
what it counts is guarded by a lock.

## The connections of a pool

`Pool::in_use()` says how many connections the pool has lent and not had
back, `idle()` how many are open and unused, and `size()` the most it
opens; `AsyncPool` has the same three, and `in_flight()`, how many requests
and batches sent with it have not finished. A program reads them when its
metrics are collected. `in_use()` throws `LibraryError` with a `kmipkit_c`
older than 1.2.0, or linked statically.

## Example

[`telemetry.cpp`](../../bindings/cpp/examples/telemetry.cpp) counts the
calls, the failures and the time from the events of a pool, and prints the
connections in use.
