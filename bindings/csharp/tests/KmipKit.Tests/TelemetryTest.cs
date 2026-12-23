#nullable enable

using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Linq;
using Xunit;

namespace KmipKit.Tests;

/// <summary>The events of a call and <see cref="Telemetry"/> (docs/telemetry.md).</summary>
public sealed class TelemetryTest
{
    [Fact]
    public void EveryCallIsAnEventAMeasureAndAnActivity()
    {
        var measured = new ConcurrentBag<string>();
        var gauges = new ConcurrentBag<string>();
        using var meters = new MeterListener();
        meters.InstrumentPublished = (instrument, listener) =>
        {
            if (instrument.Meter.Name == Telemetry.Name)
            {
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
            using (var client = pool.Get())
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

        Assert.Equal(new[] { "Discover Versions ", "Get SERVER" }, measured.OrderBy(s => s));
        Assert.Equal(new[] { "idle=0", "used=1" }, gauges.OrderBy(s => s));
        Assert.Equal(new[] { "KMIP Discover Versions Unset", "KMIP Get Error" }, activities.OrderBy(s => s));
        var events = calls.ToArray();
        Assert.Equal("Discover Versions", events[0].Operation);
        Assert.Null(events[0].ErrorKind);
        Assert.Equal(ErrorKind.Server, events[1].ErrorKind);
        Assert.NotNull(events[1].ResultReason);
    }
}
