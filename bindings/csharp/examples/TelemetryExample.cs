#nullable enable

using System;
using System.Diagnostics.Metrics;
using KmipKit;

namespace KmipKit.Examples;

/// <summary>
/// Metrics of every call: calls per operation, how long they take, why they fail, and the connections of a pool
/// (docs/csharp/telemetry.md). They are .NET metrics of the meter "kmipkit": OpenTelemetry for .NET exports them with
/// AddMeter("kmipkit"), and the activities with AddSource("kmipkit"). This program listens to them itself and prints
/// them, so that it needs no package.
/// </summary>
internal static class TelemetryExample
{
    internal static int Run()
    {
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meters) =>
        {
            if (instrument.Meter.Name == Telemetry.Name)
            {
                meters.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>((instrument, value, tags, _) =>
        {
            var line = $"{instrument.Name} {value * 1000:F1} ms";
            foreach (var tag in tags)
            {
                line += $" {tag.Key}={tag.Value}";
            }
            Console.WriteLine(line);
        });
        listener.SetMeasurementEventCallback<int>((instrument, value, tags, _) =>
            Console.WriteLine($"{instrument.Name} {value} {string.Join(" ", tags.ToArray())}"));
        listener.Start();
        try
        {
            // Every client of the pool gives its events to Telemetry.Record.
            using var pool = Pool.Open(Common.Options().WithTrace(Telemetry.Record), 2);
            Telemetry.ObservePool("kms", pool);
            using var client = pool.Get();
            var key = client.CreateAesKey(256).WithName($"kmipkit-csharp-telemetry-{Environment.ProcessId}").Send().UniqueIdentifier;
            // A failure is measured too, with its kind and the server's reason.
            try
            {
                client.Get("no such object").Send();
            }
            catch (KmipServerException)
            {
            }
            listener.RecordObservableInstruments();
            Common.Remove(client, key);
            return 0;
        }
        catch (KmipException error)
        {
            return Common.Report(error);
        }
    }
}
