# 0068. The span of a call is under the span of the program, in every language

**Status:** Accepted · 2026-12-25. Changes
[0047](0047-metrics-and-traces.md): C and C++ have an adapter for
OpenTelemetry too, and the span of a call always has its parent.

## Context

[0047](0047-metrics-and-traces.md) made the span of a call the child of the
span that is current on the thread that ends the call. In an asynchronous pool
that thread is one of the library, where nothing of the program is current: the
span had no parent. In Go it had none in any call, because the context of a Go
program is a value and not something of the thread. C and C++ had the events
and no adapter. And a request that was cancelled under way left no event.

## Decision

1. **An event says which request it is of.** `kmip_event` has a new last field,
   `call_user`: the `user` given with the completion function of the request.
   Each binding already keeps an entry for each request until its answer; the
   context where the request was made is kept there too, and the trace runs in
   it. It is taken only if the pool has a trace, and nothing is left after the
   answer. The core of Rust knows nothing of contexts.
2. **Each language uses what it has for this**: the `ExecutionContext` of .NET,
   `contextvars` of Python, `AsyncLocalStorage` of Node.js. In these three it
   works for any trace. Java and C++ have nothing standard, so the program, or
   the adapter for it, says how it is taken and put back: `TraceContext`, in
   both. In C the program sends the request with `kmip_otel_call`.
3. **In Go an event has the `context.Context` of its call** (`Event.Context`),
   and `WithContext` gives a view of a client, of a pool or of a signing key
   whose calls have a context. The functions that take no `ctx` keep their
   signatures, which a second one with a `ctx` for each would have doubled. A
   `ctx` given to a call wins over that of the view.
4. **The adapters of C and C++ are headers with their source inside**, over
   opentelemetry-cpp. A compiled one would have to be built for each compiler
   and each version of that library, and would be a dependency of a library that
   has none.
5. **A cancelled request ends as a call**, with the kind of error `CANCELLED`.
   In Rust it is an event of its own, `Cancelled`: `ErrorKind` has no such kind,
   because a future that was dropped returns no error.

## Consequences

- A request of an asynchronous pool with a trace keeps one reference more while
  it is in flight.
- A program that wraps the adapter of Java in a trace of its own must do it with
  `andThen`, or implement `TraceContext`: the page says so.
- With a `kmipkit_c` older than 1.4.0 the span of an asynchronous call has no
  parent, as before.
- A request that fails, or is cancelled, before it has a connection has made no
  call, and has no `Call` event: a `PoolWaited` says how long it waited.
- The names of the spans and of the metrics do not change
  ([where they differ from the conventions](../telemetry.md#names)).
