# Metrics and traces in C++

What is measured, and the names a metrics backend should use, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

The library gives the events of the trace. From 1.4.0 on, an optional
[adapter](#opentelemetry) turns them into OpenTelemetry metrics and spans. A
program that uses another metrics library (a Prometheus client, its own
counters) hands them to it, with the names of that page.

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

## OpenTelemetry

`kmipkit::Telemetry`, of `<kmipkit/telemetry.hpp>`, uses
[opentelemetry-cpp](https://github.com/open-telemetry/opentelemetry-cpp), 1.12
or later. `<kmipkit/kmipkit.hpp>` does not include it, and the library does not
depend on it: a program that includes it links opentelemetry-cpp itself.

```cpp
kmipkit::Telemetry telemetry; // after the SDK is installed
options.trace = telemetry.trace();
auto pool = kmipkit::Pool::open(options, 4);
const auto observed = telemetry.observe_pool("kms", pool);
```

- `Telemetry()` uses the global meter and tracer providers;
  `Telemetry(meters, tracers)` the ones given. Make one for the program.
- To log the trace as well, call `telemetry.record(event)` from a function of
  your own.
- `observe_pool` and `observe_async_pool` report the connections of a pool until
  what they return is destroyed. Destroy it before the pool, and do not move the
  pool meanwhile.
- opentelemetry-cpp has no way for a library to ask for the buckets of a
  histogram, and its own are for milliseconds. Give the two histograms buckets
  in seconds with a view, as [`otel.cpp`](../../bindings/cpp/examples/otel.cpp)
  does.

### The parent of a span

The span of a call has as its parent the span that is active where the call is
made. A client, also one of a `Pool`, calls its trace in the thread of the call.

An `AsyncPool` calls it in a thread of the library. With `kmipkit_c` 1.4.0 or
later, the context that is active where the request is made is taken, kept until
the request is answered, and active while its trace runs. It is taken only if
the pool has a trace. A request cancelled under way is measured too, with
`error.type` `CANCELLED`.

Making a `Telemetry` sets this up for the whole program, with
`kmipkit::set_trace_context(kmipkit::Telemetry::context())`. A program with
another tracing library calls `set_trace_context` with its own `TraceContext`:
`capture` takes what is active, and `enter` makes it active until what it
returns is destroyed.

[`otel.cpp`](../../bindings/cpp/examples/otel.cpp) has it all, with exporters
that print.

## Example

Without OpenTelemetry, [`telemetry.cpp`](../../bindings/cpp/examples/telemetry.cpp) counts the
calls, the failures and the time from the events of a pool, and prints the
connections in use.
