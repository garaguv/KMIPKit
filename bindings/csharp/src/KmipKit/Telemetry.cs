// Metrics and traces of every call with System.Diagnostics: docs/telemetry.md.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace KmipKit;

/// <summary>
/// Turns the events of a client's trace into .NET metrics (<see cref="Meter"/>) and
/// activities (<see cref="ActivitySource"/>), both named <c>kmipkit</c>, which OpenTelemetry
/// for .NET exports with <c>AddMeter("kmipkit")</c> and <c>AddSource("kmipkit")</c>. Their version is that of the
/// library (<see cref="Kmip.LibraryVersion"/>). No
/// package is needed: both are part of .NET. From 1.2.0 on.
/// </summary>
/// <example><code>
/// var pool = Pool.Open(new ClientOptions { Host = "kms", Trace = Telemetry.Record }, 4);
/// Telemetry.ObservePool("kms", pool);
/// </code></example>
public static class Telemetry
{
    /// <summary>The name of the meter and of the activity source.</summary>
    public const string Name = "kmipkit";

    private static readonly Meter Meter = new(Name, Kmip.LibraryVersion);
    private static readonly ActivitySource Source = new(Name, Kmip.LibraryVersion);

    private static readonly Histogram<double> Calls = Meter.CreateHistogram<double>(
        "rpc.client.call.duration", "s", "How long each KMIP call took, retries included.");

    private static readonly Histogram<double> Waits = Meter.CreateHistogram<double>(
        "kmip.client.connection.wait_time", "s", "How long a call waited for a connection of a full pool.");

    // The pools observed, by name; weak, so that a gauge does not keep a pool alive.
    private static readonly List<(string Name, WeakReference<Func<int[]>> Usage)> Pools = new();

    // What every pool observed holds, as long as it lives: the function the list points to.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<object, Func<int[]>> Keep = new();

    static Telemetry()
    {
        Meter.CreateObservableUpDownCounter("kmip.client.connection.count", () => Measure(usage =>
        {
            var idle = Measurement(usage.Values[1], usage.Name, "idle");
            return usage.Values[0] < 0
                ? new[] { idle }
                : new[] { Measurement(usage.Values[0], usage.Name, "used"), idle };
        }), "{connection}", "Connections of a pool, used or idle.");
        Meter.CreateObservableUpDownCounter("kmip.client.connection.max", () => Measure(usage => new[]
        {
            Measurement(usage.Values[2], usage.Name, null),
        }), "{connection}", "The most connections a pool opens.");
    }

    /// <summary>
    /// Records one event: a call is a measure of <c>rpc.client.call.duration</c> and an
    /// activity; a wait for a pool, a measure of <c>kmip.client.connection.wait_time</c>. Other
    /// events are not used. Give it as the trace (<c>Trace = Telemetry.Record</c>), or call it
    /// from a trace of your own.
    /// </summary>
    public static void Record(Event e)
    {
        if (e.Kind == EventKind.PoolWaited)
        {
            Waits.Record(e.DurationUs / 1e6);
            return;
        }
        if (e.Kind != EventKind.Call)
        {
            return;
        }
        var tags = new TagList { { "rpc.system.name", "kmip" }, { "rpc.method", e.Operation } };
        if (e.ErrorKind is { } kind)
        {
            tags.Add("error.type", KindName(kind));
        }
        if (e.ResultReason is { } reason)
        {
            tags.Add("kmip.result_reason", reason);
        }
        Calls.Record(e.DurationUs / 1e6, tags);
        if (!Source.HasListeners())
        {
            return;
        }
        var end = DateTimeOffset.UtcNow;
        using var activity = Source.StartActivity(
            "KMIP " + e.Operation, ActivityKind.Client, default(ActivityContext), tags,
            startTime: end - TimeSpan.FromTicks((long)e.DurationUs * 10));
        if (activity is null)
        {
            return;
        }
        if (e.ErrorKind is { } failed)
        {
            activity.SetStatus(ActivityStatusCode.Error, KindName(failed));
        }
        activity.SetEndTime(end.UtcDateTime);
    }

    /// <summary>
    /// Reports the connections of <paramref name="pool"/> while it is alive and open, as
    /// <c>kmip.client.connection.count</c> (<c>used</c> and <c>idle</c>) and
    /// <c>kmip.client.connection.max</c>, with <c>kmip.pool.name</c>. A kmipkit_c older than 1.2.0 does not say how
    /// many are used: the others are reported. A pool is reported once: observed again, under its last name.
    /// </summary>
    /// <returns>What stops the reports when disposed.</returns>
    public static IDisposable ObservePool(string name, Pool pool) =>
        Observe(name, pool, () => new[] { Used(() => pool.InUse), pool.Idle, pool.Size });

    /// <summary><see cref="ObservePool(string, Pool)"/> for an asynchronous pool.</summary>
    /// <returns>What stops the reports when disposed.</returns>
    public static IDisposable ObservePool(string name, AsyncPool pool) =>
        Observe(name, pool, () => new[] { Used(() => pool.InUse), pool.Idle, pool.Size });

    // -1 with a kmipkit_c older than 1.2.0, which does not say it.
    private static int Used(Func<int> read)
    {
        try
        {
            return read();
        }
        catch (NotSupportedException)
        {
            return -1;
        }
    }

    private static Observed Observe(string name, object pool, Func<int[]> usage)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(pool);
        var entry = new WeakReference<Func<int[]>>(usage);
        lock (Pools)
        {
            if (Keep.TryGetValue(pool, out Func<int[]>? before))
            {
                Pools.RemoveAll(one => one.Usage.TryGetTarget(out Func<int[]>? usage) && usage == before);
            }
            Keep.AddOrUpdate(pool, usage);
            Pools.Add((name, entry));
        }
        return new Observed(entry);
    }

    private sealed class Observed(WeakReference<Func<int[]>> entry) : IDisposable
    {
        public void Dispose()
        {
            lock (Pools)
            {
                Pools.RemoveAll(one => ReferenceEquals(one.Usage, entry));
            }
        }
    }

    private static IEnumerable<Measurement<int>> Measure(
        Func<(string Name, int[] Values), Measurement<int>[]> measure)
    {
        var measured = new List<Measurement<int>>();
        lock (Pools)
        {
            Pools.RemoveAll(entry => !entry.Usage.TryGetTarget(out _));
            foreach (var (name, weak) in Pools)
            {
                if (!weak.TryGetTarget(out var usage))
                {
                    continue;
                }
                try
                {
                    measured.AddRange(measure((name, usage())));
                }
                catch (ObjectDisposedException)
                {
                    // Closed and not collected yet: nothing to say.
                }
            }
        }
        return measured;
    }

    // The name of the kind as in every language: SERVER, NO_COMMON_VERSION.
    private static string KindName(ErrorKind kind)
    {
        var name = kind.ToString();
        var upper = new System.Text.StringBuilder();
        for (var i = 0; i < name.Length; i++)
        {
            if (i > 0 && char.IsUpper(name[i]))
            {
                upper.Append('_');
            }
            upper.Append(char.ToUpperInvariant(name[i]));
        }
        return upper.ToString();
    }

    private static Measurement<int> Measurement(int value, string pool, string? state) =>
        state is null
            ? new Measurement<int>(value, new KeyValuePair<string, object?>("kmip.pool.name", pool))
            : new Measurement<int>(value, new KeyValuePair<string, object?>("kmip.pool.name", pool),
                new KeyValuePair<string, object?>("kmip.client.connection.state", state));
}
