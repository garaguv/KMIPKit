#nullable enable

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The events of a call and <see cref="Telemetry"/> (docs/telemetry.md).</summary>
public sealed class TelemetryTest
{
    static TelemetryTest() => TestServer.EnsureLibraryLoaded();

    [Fact]
    public void EveryCallIsAnEventAMeasureAndAnActivity()
    {
        var measured = new ConcurrentBag<string>();
        var gauges = new ConcurrentBag<string>();
        using var meters = new MeterListener();
        var versions = new ConcurrentBag<string?>();
        meters.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == Telemetry.Name)
            {
                versions.Add(instrument.Meter.Version);
                listener.EnableMeasurementEvents(instrument);
            }
        };
        meters.SetMeasurementEventCallback<double>((instrument, _, tags, _) =>
        {
            var named = tags.ToArray().ToDictionary(t => t.Key, t => t.Value);
            if (instrument.Name == "rpc.client.call.duration" && named["rpc.method"] as string != "Destroy")
            {
                Assert.Equal("kmip", named["rpc.system.name"]);
                measured.Add($"{named["rpc.method"]} {named.GetValueOrDefault("error.type")}");
            }
        });
        meters.SetMeasurementEventCallback<int>((instrument, value, tags, _) =>
        {
            var named = tags.ToArray().ToDictionary(t => t.Key, t => t.Value);
            if (instrument.Name == "kmip.client.connection.count" && named["kmip.pool.name"] as string == "telemetry-test")
            {
                gauges.Add($"{named["kmip.client.connection.state"]}={value}");
            }
        });
        meters.Start();
        var activities = new ConcurrentBag<string>();
        using var tracing = new ActivityListener
        {
            ShouldListenTo = source => source.Name == Telemetry.Name,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                versions.Add(activity.Source.Version);
                if (activity.DisplayName != "KMIP Destroy")
                {
                    activities.Add($"{activity.DisplayName} {activity.Status}");
                }
            },
        };
        ActivitySource.AddActivityListener(tracing);

        var calls = new ConcurrentQueue<Event>();
        var options = TestServer.Get().Options().WithTrace(e =>
        {
            if (e.Kind == EventKind.Call)
            {
                calls.Enqueue(e);
            }
            Telemetry.Record(e);
        });
        using (var pool = Pool.Open(options, 2))
        {
            Telemetry.ObservePool("before", pool);
            var observed = Telemetry.ObservePool("telemetry-test", pool);
            using (var client = pool.Acquire())
            {
                Assert.Equal(1, pool.InUse);
                client.DiscoverVersions(new DiscoverVersionsRequest());
                Assert.Throws<KmipServerException>(() => client.Get("no-such-object").Send());
                meters.RecordObservableInstruments();
            }
            Assert.Equal(0, pool.InUse);

            // Stopped: nothing more is said of the pool.
            var said = gauges.Count;
            observed.Dispose();
            meters.RecordObservableInstruments();
            Assert.Equal(said, gauges.Count);
        }

        // Closed: it still says its size, and nothing is said of it.
        var closed = Pool.Open(options, 1);
        using (Telemetry.ObservePool("telemetry-test", closed))
        {
            closed.Dispose();
            meters.RecordObservableInstruments();
        }
        Assert.Equal(1, closed.Size);

        Assert.Equal(new[] { "Discover Versions ", "Get SERVER" }, measured.OrderBy(s => s));
        Assert.Equal(new[] { "idle=0", "used=1" }, gauges.OrderBy(s => s));
        Assert.Equal(new[] { "KMIP Discover Versions Unset", "KMIP Get Error" }, activities.OrderBy(s => s));
        var events = calls.ToArray();
        Assert.Equal("Discover Versions", events[0].Operation);
        Assert.Equal([Kmip.LibraryVersion], versions.Distinct());
        Assert.Null(events[0].ErrorKind);
        Assert.Equal(ErrorKind.Server, events[1].ErrorKind);
        Assert.NotNull(events[1].ResultReason);
    }

    /// <summary>
    /// The server chooses the number: the activity says it, and the measure, whose tags a backend keeps, does not.
    /// </summary>
    [Fact]
    public void AReasonKmipDoesNotNameIsOneValueOfTheMeasure()
    {
        // The meter is of the whole process: only what this test records.
        const string Operation = "A Reason Of This Test";
        const string Key = "kmip.result_reason";
        var measured = new List<object?>();
        var said = new List<object?>();
        using var meters = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Name == "rpc.client.call.duration")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        meters.SetMeasurementEventCallback<double>((_, _, tags, _) =>
        {
            var named = tags.ToArray().ToDictionary(t => t.Key, t => t.Value);
            if (named["rpc.method"] as string == Operation)
            {
                measured.Add(named[Key]);
            }
        });
        meters.Start();
        using var tracing = new ActivityListener
        {
            ShouldListenTo = source => source.Name == Telemetry.Name,
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = activity =>
            {
                if (activity.DisplayName == "KMIP " + Operation)
                {
                    said.Add(activity.GetTagItem(Key));
                }
            },
        };
        ActivitySource.AddActivityListener(tracing);

        foreach (var reason in new[] { "0x80000001", "0x80000002", "Item Not Found" })
        {
            Telemetry.Record(new Event(EventKind.Call, null, null, 0, null, 0, 0, 0, null, null)
            {
                Operation = Operation, DurationUs = 1000, ErrorKind = ErrorKind.Server, ResultReason = reason,
            });
        }

        Assert.Equal(new object?[] { "_OTHER", "_OTHER", "Item Not Found" }, measured);
        Assert.Equal(new object?[] { "0x80000001", "0x80000002", "Item Not Found" }, said);
    }

    /// <summary>The activities of the library made meanwhile, each with that it is under.</summary>
    private sealed class Listened : IDisposable
    {
        private readonly ConcurrentQueue<Activity> _made = new();
        private readonly ActivityListener _listener;

        internal Listened()
        {
            _listener = new ActivityListener
            {
                ShouldListenTo = source => source.Name == Telemetry.Name,
                Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
                ActivityStopped = _made.Enqueue,
            };
            ActivitySource.AddActivityListener(_listener);
        }

        /// <summary>Those under <paramref name="parent"/>, in order.</summary>
        internal IEnumerable<string> Under(Activity parent) => _made
            .Where(one => one.ParentSpanId == parent.SpanId && one.TraceId == parent.TraceId)
            .Select(one => $"{one.DisplayName} {one.GetTagItem("error.type")}".TrimEnd()).Order();

        internal int Count => _made.Count;

        public void Dispose() => _listener.Dispose();
    }

    private static readonly QueryRequest Query = new();

    [Fact]
    public void TheActivityOfACallOfAClientIsUnderThatOfTheProgram()
    {
        using var listened = new Listened();
        using var client = Client.Connect(EnvelopeTest.Options().WithTrace(Telemetry.Record));
        using var envelope = new Envelope(EnvelopeTest.KmsKey(client));
        using var task = new Activity("task").Start();
        client.Query(Query);
        using var batch = client.Batch();
        batch.Add(Query);
        batch.Send();
        envelope.Seal(client, [1], []);
        Assert.Equal(["KMIP Batch", "KMIP Encrypt", "KMIP Query"], listened.Under(task));
    }

    [Fact]
    public async Task TheActivityOfARequestOfAnAsyncPoolIsUnderWhereItWasMade()
    {
        using var listened = new Listened();
        await using var pool = AsyncPool.Open(TestServer.Get().Options().WithTrace(Telemetry.Record), 2);

        async Task<Activity> Work(string name)
        {
            using var task = new Activity(name).Start();
            using var batch = pool.Batch();
            batch.Add(Query);
            // In flight at once, those of the other task too.
            await Task.WhenAll(pool.QueryAsync(Query), pool.SendRawAsync(Query), batch.SendAsync());
            await pool.QueryAsync(Query);
            Assert.Same(task, Activity.Current);
            return task;
        }

        Activity[] tasks = await Task.WhenAll(Work("first"), Work("second"));
        foreach (Activity task in tasks)
        {
            Assert.Equal(["KMIP Batch", "KMIP Query", "KMIP Query", "KMIP Query"], listened.Under(task));
        }
        Assert.Equal(8, listened.Count);
    }

    /// <summary>Answers nothing.</summary>
    private sealed class Silent : IAsyncTransport
    {
        internal SemaphoreSlim Asked { get; } = new(0);

        public Task<byte[]> ExchangeAsync(byte[] request)
        {
            Asked.Release();
            return new TaskCompletionSource<byte[]>().Task;
        }

        public void Dispose()
        {
        }
    }

    [Fact]
    public async Task ACancelledRequestIsAnActivityWithItsError()
    {
        using var listened = new Listened();
        var transport = new Silent();
        await using var pool = AsyncPool.Over(transport, KmipVersion.V2_1);
        // What is current is kept only for a trace.
        var flows = new AsyncLocal<string> { Value = "here" };
        var seen = new ConcurrentQueue<string?>();
        pool.SetTrace(e =>
        {
            seen.Enqueue(flows.Value);
            Telemetry.Record(e);
        });
        using var stop = new CancellationTokenSource();
        using var task = new Activity("task").Start();
        Task sent = pool.QueryAsync(Query, stop.Token);
        Assert.True(await transport.Asked.WaitAsync(TimeSpan.FromSeconds(30)));
        stop.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sent);
        // Every request has ended, and so has told its end.
        await pool.DisposeAsync();
        Assert.Equal(["KMIP Query CANCELLED"], listened.Under(task));
        Assert.All(seen, value => Assert.Equal("here", value));
    }
}
