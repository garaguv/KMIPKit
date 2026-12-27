# Metrics and traces in C#

What is measured, and the names, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

## The events

Every client gives its trace function ([diagnostics](diagnostics.md)) an
event of kind `EventKind.Call` when a call ends, and a pool one of kind
`EventKind.PoolWaited` when a call waited for a connection. A `Call` has
`Operation` (`Create`, `Get`; `Batch`; `Message` for one
already encoded), `DurationUs`, `ErrorKind` (null
when it succeeded) and `ResultReason` (the server's *Result Reason*, or
null); a `PoolWaited` has `DurationUs`. `Pool.InUse` and `AsyncPool.InUse`
say how many connections are lent, next to `Idle` and `Size`.

## Metrics and activities

`Telemetry` turns those events into .NET metrics and activities, with
`System.Diagnostics.Metrics` and `ActivitySource`, which are part of .NET:
the package needs nothing more. Both are named `kmipkit`
(`Telemetry.Name`).

```csharp
options.Trace = Telemetry.Record;
await using var pooled = AsyncPool.Open(options, 4);
Telemetry.ObservePool("kms", pooled);
```

- `Telemetry.Record` is the trace, or is called from a trace of your own
  that also logs. The version of the meter and of the activity source is that of
  the library.
- `Telemetry.ObservePool(name, pool)` reports the connections of a `Pool`
  or an `AsyncPool` while it is alive and open; disposing what it returns
  stops them.

The activity of a call has as its parent the activity that was current
(`Activity.Current`) where the call was made. A `Client`, also one of a
`Pool`, calls its trace in the thread of the call. An `AsyncPool` calls it in
a thread of the library; from 1.4.0 on, and with `kmipkit_c` 1.4.0 or later,
it runs there in the `ExecutionContext` of the code that made the request. So
`Activity.Current` and every other `AsyncLocal` are those of the request, also
in a trace of your own that calls `Telemetry.Record`. The context is taken
only if the pool has a trace, and kept until the request is answered. A
request that is cancelled is measured too, with `error.type` `CANCELLED`.

OpenTelemetry for .NET exports them when told their names. The views give
the two histograms buckets in seconds: without them the SDK uses its own,
which are for milliseconds (0, 5, 10, 25...), and nearly every call falls in
the first one. .NET 8 has no way for the library to ask for them itself.

```text
var seconds = new ExplicitBucketHistogramConfiguration
{
    Boundaries = [0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05,
        0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60],
};
builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics
        .AddMeter("kmipkit")
        .AddView("rpc.client.call.duration", seconds)
        .AddView("kmip.client.connection.wait_time", seconds))
    .WithTracing(tracing => tracing.AddSource("kmipkit"));
```

`dotnet-counters monitor --counters kmipkit` shows the metrics of a running
program with no change to it. An activity is made only when something
listens to the source.

With ASP.NET Core, `AddKmipKit` sets the trace and observes the pool it
registers if `KmipKit:Telemetry` is `true` ([ASP.NET Core](aspnetcore.md)).

[`TelemetryExample.cs`](../../bindings/csharp/examples/TelemetryExample.cs)
listens to the meter itself and prints every measure.
