# Metrics and traces in C#

What is measured, and the names, are on the
[page for every language](../telemetry.md). From 1.2.0 on.

## The events

Every client gives its trace function ([diagnostics](diagnostics.md)) an
event of kind `EventKind.Call` when a call ends, and a pool one of kind
`EventKind.PoolWaited` when a call waited for a connection. A `Call` has
`Operation` (`Create`, `Get`, `Batch`), `DurationUs`, `ErrorKind` (null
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
  that also logs.
- `Telemetry.ObservePool(name, pool)` reports the connections of a `Pool`
  or an `AsyncPool` while it is alive and open.

OpenTelemetry for .NET exports them when told their names:

```text
builder.Services.AddOpenTelemetry()
    .WithMetrics(metrics => metrics.AddMeter("kmipkit"))
    .WithTracing(tracing => tracing.AddSource("kmipkit"));
```

`dotnet-counters monitor --counters kmipkit` shows the metrics of a running
program with no change to it. An activity is made only when something
listens to the source.

With ASP.NET Core, `AddKmipKit` does this for the pool it registers
([ASP.NET Core](aspnetcore.md)).

[`TelemetryExample.cs`](../../bindings/csharp/examples/TelemetryExample.cs)
listens to the meter itself and prints every measure.
