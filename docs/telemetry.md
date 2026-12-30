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
- **An adapter for OpenTelemetry**, optional, in every language: it turns
  those events into metrics and spans with the language's standard
  OpenTelemetry API, and reads the pools' connections. A program that does
  not use OpenTelemetry does not get its dependency. C and C++ have theirs
  from 1.4.0 on, over opentelemetry-cpp.

How each language does it: [Rust](rust/telemetry.md), [C](c/telemetry.md),
[Java](java/telemetry.md), [C#](csharp/telemetry.md),
[C++](cpp/telemetry.md), [Python](python/telemetry.md),
[Go](go/telemetry.md), [Node.js](node/telemetry.md). Why it is made so:
[decision 0047](decisions/0047-metrics-and-traces.md).

## The events

| Event | When | What it says |
|---|---|---|
| `Call` | Once for each call of the program, when it ends, after the `Failed` event if it failed. A batch is one call. | The operation as KMIP names it (`Create`, `Get`; `Batch` for a batch, `Message` for one the program encoded itself); how long the whole call took, retries and waits included; the kind of error if it failed ([the kinds](diagnostics.md#error-kinds)); the server's *Result Reason* (`Item Not Found`) if the server refused and said why. |
| `PoolWaited` | When a pool had every connection in use and a call waited for one, whether it got one or failed with `PoolTimeout`. | How long it waited. |

**A call that is cancelled**, from 1.4.0 on. A request of an asynchronous pool
that the program cancels while it is under way ends as a `Call` whose kind of
error is `CANCELLED`. In Rust, where cancelling is dropping the future of the
call (`tokio::time::timeout`, `select!`), the event is `Cancelled`, with the
operation, the time and, from 1.5.0 on, whether it may have been sent. Before 1.4.0 such a call left no event, and so no
measure and no span.

**A call that never had a connection has no `Call` event**: one that fails
with `PoolTimeout`, one whose connection cannot be opened by a pool, and one
cancelled while it still waited. A `PoolWaited` says how long it waited.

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
| `rpc.client.call.duration` | Histogram, one measure per call | `s` | `rpc.system.name` = `kmip`, `rpc.method` = the operation, `error.type` = the kind of error (`SERVER`, `TIMEOUT`, ...) if it failed, `kmip.result_reason` = the server's reason (`Item Not Found`) if it gave one, `_OTHER` if KMIP does not name it |
| `kmip.client.connection.wait_time` | Histogram, one measure per wait | `s` | none |
| `kmip.client.connection.count` | Gauge (an up-down counter read when exported) | `{connection}` | `kmip.pool.name`, `kmip.client.connection.state` = `used` or `idle` |
| `kmip.client.connection.max` | The same | `{connection}` | `kmip.pool.name` |

`idle` counts the connections of the pool that nobody is using. One that was closed, after a failure, a
cancelled request or each request (`PerRequest`), counts too: its next request opens it again.

The two histograms have buckets in seconds, from 0.1 ms to one minute, those the conventions give for `rpc.client.call.duration`: 0.0001,
0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1,
2.5, 5, 10, 30, 60. In Rust, Java, Python, Go and Node.js the
library asks the SDK for them, and a view of the program's own comes before. In
[C](c/telemetry.md#opentelemetry), [C#](csharp/telemetry.md) and
[C++](cpp/telemetry.md#opentelemetry), OpenTelemetry has no way to ask: the
program gives them, with a view.

The number of calls, and of failures, is the count of the histogram: a
backend counts its measures (in Prometheus,
`rpc_client_call_duration_seconds_count`, by `rpc_method` and
`error_type`).

A backend keeps a series for each set of values the attributes have, so the
measures only have values from lists that end. A *Result Reason* that KMIP does
not name is a number the server chooses: it is `_OTHER` in the measure, the word
OpenTelemetry has for a value that is not one of those known, and only the span
says which it was (`0x80000001`). From 1.6.0 on; before, the measure had the
number.

**Spans.** Each call is a span of kind *client* named `KMIP` and the
operation (`KMIP Create`), with the attributes of the measure (the reason as the
server gave it), and the
status *error* with the kind of error when it failed. It is made when the
call ends, with its start time set back. The meter and the tracer are named
`kmipkit`.

**The parent of the span is the span that was current where the call was
made**, in every language, from 1.4.0 on:

- A call of a client, of a pool of clients, a batch, and what makes calls
  through them (the envelope, moving keys, a signing key, a crypto-agility
  task): the trace function is called by the thread that makes the call, and
  the adapter finds the span of the program there. In Go it is the span of the
  `ctx` the call was given, or that of `WithContext`
  ([Go](go/telemetry.md#the-parent-of-a-span)).
- A request of an asynchronous pool: its events are told on a thread of the
  library, so each binding takes the context where the request is made, keeps
  it with the request until its answer is delivered, and runs the trace
  function in it. Nothing is kept after the answer, and nothing is taken when
  no trace is set. In C, `kmip_otel_call` does it, which the program calls for
  each request ([C](c/telemetry.md#the-parent-of-a-span)). In Rust the trace is
  called in the task that made the call.

How each language takes the context, and what a program that wraps the adapter
in its own trace function does to keep it, is on its page.

**Known differences from the conventions of OpenTelemetry** for the spans of
an RPC client, kept because the names were released in 1.2.0:

- The name of the span is `KMIP` and the operation. The conventions ask for
  the method alone (`Create`), which `rpc.method` has.
- The spans and the measures have no `server.address` nor `server.port`, which
  the conventions ask for when they are available: the events do not say which
  server the call went to.

The pool's gauges are given the name the program gives the pool, so that
several pools can be told apart: give each its own, since a backend adds up
those of one name. What `observePool` returns stops them, to put another pool
under a name; in Rust, `stop_observing_pool` or dropping the pool does. In C and C++ it must be stopped
before the pool goes. A pool is reported once: observed again, under its last
name. Nothing is reported of a pool that is closed; in C, once its
observation is freed. They do not
keep the pool open, except in Go, which holds it until it is closed or the
function `ObservePool` returned is called.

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
