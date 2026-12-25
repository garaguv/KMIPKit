# 0047. Metrics and traces: one more event of the trace, and an optional adapter per language

**Status:** Accepted · 2026-12-19. Changed by
[0066](0066-the-context-of-a-request.md) (an adapter for C and C++, and the
parent of a span). Adds to
[0019](0019-the-c-abi.md) (two kinds of event, four fields at the end of
`kmip_event`, `kmip_pool_in_use`) and
[0032](0032-where-an-error-comes-from-and-the-librarys-logs.md)

## Context

A program that runs KMIPKit in production wants to see, in Prometheus,
Grafana or any OpenTelemetry backend, how many calls it makes of each
operation, how long they take, why they fail, and how busy its pools are.
The library already tells a function of the program what each client does
(the trace: request, response, retry, failure), in every language through
the C ABI, and its logs (`KMIPKIT_LOG`). Neither says when a call ends, how
long it took as a whole, nor how long a pool made it wait.

Most programs do not use OpenTelemetry, and a library must not force a
dependency on them.

## Decision

1. **The trace gets two events**, in Rust and through C to every binding:
   `Call`, once per call of the program when it ends (operation, how long it
   took, the kind of error and the server's *Result Reason* if it failed;
   a batch is one call, `Batch`), and `PoolWaited`, when a pool had every
   connection in use and the call waited (how long). The pools also say how
   many connections are in use (`in_use`, with `size` and `idle` that they
   had). No new callback: the trace already reaches every language, every
   client of a pool and the asynchronous clients.
2. **An adapter per language turns the events into OpenTelemetry metrics
   and spans**, with that language's standard API, and is optional: Rust
   behind the feature `opentelemetry`; Java with
   `io.opentelemetry:opentelemetry-api` as an optional dependency; C# with
   `System.Diagnostics.Metrics` and `ActivitySource`, which need no package;
   Python with the extra `kmipkit[otel]`; Go in the module
   `github.com/garaguv/KMIPKit/bindings/go/otel`, so the main module stays
   free of it. C and C++ get the events only, documented.
3. **Names follow the OpenTelemetry conventions of RPC and connection
   pools** where they exist, and say `kmip` where they do not
   ([the list](../telemetry.md#names)). The same in every language.
4. **Nothing changes for a program without a trace**: the library reads
   the clock once per call, and makes no event.

## Consequences

- A program with a trace sees one more line per call; one that matches the
  events by kind ignores the new kinds, as it was told to.
- The adapter sets the trace: a program that also wants the trace for
  itself calls the adapter from its own function.
- With the adapter, the request and response events are still made (their
  text costs a few microseconds per call); a client that only wants metrics
  pays that, small next to a round trip to the server.
- The span of a call is made when it ends, with its start time set back:
  it is the child of the span current on the thread that ends the call.
