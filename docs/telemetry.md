# Metrics and traces

A program that runs KMIPKit in production can see, in Prometheus, Grafana
or any OpenTelemetry backend: how many calls it makes of each operation,
how long they take, which fail and why, and how busy its pools are. From
1.2.0 on.

It is in two parts:

- **The events of the trace.** Every client tells the function given as
  its trace one `Call` event when a call ends, and a pool tells it a
  `PoolWaited` event when a call had to wait for a connection. They are
  there in every language, C and C++ included, with no other dependency.
  A pool also says how many of its connections are in use.
- **An adapter for OpenTelemetry**, optional, in each language but C and
  C++: it turns those events into metrics and spans with the language's
  standard OpenTelemetry API, and reads the pools' connections. A program
  that does not use OpenTelemetry does not get its dependency.

How each language does it: [Rust](rust/telemetry.md), [C](c/telemetry.md),
[Java](java/telemetry.md), [C#](csharp/telemetry.md),
[C++](cpp/telemetry.md), [Python](python/telemetry.md),
[Go](go/telemetry.md), [Node.js](node/telemetry.md). Why it is made so:
[decision 0047](decisions/0047-metrics-and-traces.md).

## The events

| Event | When | What it says |
|---|---|---|
| `Call` | Once for each call of the program, when it ends, after the `Failed` event if it failed. A batch is one call. | The operation as KMIP names it (`Create`, `Get`; `Batch` for a batch); how long the whole call took, retries and waits included; the kind of error if it failed ([the kinds](diagnostics.md#error-kinds)); the server's *Result Reason* (`Item Not Found`) if the server refused and said why. |
| `PoolWaited` | When a pool had every connection in use and a call waited for one, whether it got one or failed with `PoolTimeout`. | How long it waited. |

The *Discover Versions* a client sends while it connects is not a call of
the program, and has no `Call` event. A call that is only checked or
previewed (`validate`, `preview`) sends nothing and has none either.

The trace is one function: a program that sets the adapter and also wants
to log the trace calls the adapter from its own function.

## Names

The names follow OpenTelemetry's stable conventions for RPC, and those for
connection pools, and say `kmip` where there is no convention. They are the same in
every language.

| Metric | Instrument | Unit | Attributes |
|---|---|---|---|
| `rpc.client.call.duration` | Histogram, one measure per call | `s` | `rpc.system.name` = `kmip`, `rpc.method` = the operation, `error.type` = the kind of error (`SERVER`, `TIMEOUT`, ...) if it failed, `kmip.result_reason` = the server's reason (`Item Not Found`) if it gave one |
| `kmip.client.connection.wait_time` | Histogram, one measure per wait | `s` | none |
| `kmip.client.connection.count` | Gauge (an up-down counter read when exported) | `{connection}` | `kmip.pool.name`, `kmip.client.connection.state` = `used` or `idle` |
| `kmip.client.connection.max` | The same | `{connection}` | `kmip.pool.name` |

The two histograms ask the SDK for buckets in seconds, from 0.1 ms to one
minute, those the conventions give for `rpc.client.call.duration`: 0.0001,
0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1,
2.5, 5, 10, 30, 60. A view of the program's own comes before them. In C#
the program gives them, with a view ([C#](csharp/telemetry.md)).

The number of calls, and of failures, is the count of the histogram: a
backend counts its measures (in Prometheus,
`rpc_client_call_duration_seconds_count`, by `rpc_method` and
`error_type`).

**Spans.** Each call is a span of kind *client* named `KMIP` and the
operation (`KMIP Create`), with the attributes of the measure, and the
status *error* with the kind of error when it failed. It is made when the
call ends, with its start time set back, so its parent is the span current
in the thread that calls the trace function: with a synchronous client, or a
pool of them, the one that made the call. In Node.js it is the span active
where the call was made. **The span of a call of an asynchronous pool has no
parent** in the bindings, whose trace is called in a thread of the library (in
Rust it is called in the task that made the call), and in Go no span of a call
has one: its event carries no context.
The meter and the tracer are named `kmipkit`.

The pool's gauges are given the name the program gives the pool, so that
several pools can be told apart: give each its own, since a backend adds up
those of one name. A pool is reported once: observed again, under its last
name. In Java, C#, Python, Go and Node.js, what `observePool` returns
stops them, to put another pool under a name; in Rust, dropping the pool
does. They do not keep the pool open, except in
Go, which holds it until it is closed or the function `ObservePool` returned
is called.

## The calls an envelope makes

[Envelope encryption](envelope.md) has no metric of its own. Sealing is one
*Encrypt* and opening one *Decrypt*, counted as any call. With [data keys
kept](envelope.md#reusing-a-data-key-and-caching-opened-ones), a message that
used one makes no call and is not counted: the calls that remain are the times
there was none to use.

## What it costs

- **Without a trace**: nothing that can be measured. A call reads the clock
  once more; no event is made.
- **With the adapter**: the events of the trace are made, the request and
  the response as text too (a few microseconds a call), and passed to the
  adapter (across the C ABI, in the bindings). A histogram measure and a
  span are cheap next to a round trip to the server; with no OpenTelemetry
  provider installed they are thrown away.
